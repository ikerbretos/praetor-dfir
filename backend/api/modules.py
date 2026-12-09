"""Endpoints REST para gestión de módulos/plugins forenses, actualizaciones y plugins personalizados."""

import sys
from pathlib import Path
from typing import Any

import yaml
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from backend.core.config import settings
from backend.core.tool_installer import (
    auto_discover_tools,
    check_app_update,
    get_all_modules_status,
    get_github_token,
    get_install_status,
    install_module,
    set_github_token,
    start_auto_install_background,
    start_install_all_background,
    start_install_batch_background,
    start_install_module_background,
)
from backend.modules.custom_loader import YAMLPluginSchema
from backend.modules.registry import CUSTOM_PLUGINS_DIR, plugin_registry, reload_custom_plugins

router = APIRouter(prefix="/api/modules", tags=["modules"])
system_router = APIRouter(tags=["system"])


class ToolConfigRequest(BaseModel):
    executable_path: str
    is_enabled: bool = True


class UploadYAMLPluginRequest(BaseModel):
    filename: str
    content: str


class GithubSettingsRequest(BaseModel):
    github_token: str = ""


class InstallBatchRequest(BaseModel):
    module_ids: list[str]


def _mask_token(tok: str) -> str:
    t = (tok or "").strip()
    if not t:
        return ""
    if len(t) <= 8:
        return "****"
    return f"{t[:4]}...{t[-4:]}"


@router.get("")
def list_modules() -> list[dict[str, Any]]:
    return plugin_registry.list_statuses()


@router.get("/status")
def get_modules_status() -> dict[str, Any]:
    host_os = "windows" if sys.platform == "win32" else ("macos" if sys.platform == "darwin" else "linux")
    items = get_all_modules_status(force_refresh=False, check_remote=False)
    updates_count = sum(1 for m in items if m.get("update_available"))
    installed_count = sum(1 for m in items if m.get("is_available"))
    return {
        "host_os": host_os,
        "total": len(items),
        "installed_count": installed_count,
        "updates_count": updates_count,
        "modules": items,
    }


@router.post("/check-updates")
def check_module_updates() -> dict[str, Any]:
    host_os = "windows" if sys.platform == "win32" else ("macos" if sys.platform == "darwin" else "linux")
    items = get_all_modules_status(force_refresh=True, check_remote=True)
    updates_count = sum(1 for m in items if m.get("update_available"))
    installed_count = sum(1 for m in items if m.get("is_available"))
    return {
        "host_os": host_os,
        "total": len(items),
        "installed_count": installed_count,
        "updates_count": updates_count,
        "modules": items,
    }


@router.post("/install-all")
def install_all_modules() -> dict[str, Any]:
    return start_install_all_background(only_updates_or_missing=True)


@router.post("/install-batch")
def install_batch_modules(payload: InstallBatchRequest) -> dict[str, Any]:
    if not payload.module_ids:
        raise HTTPException(status_code=422, detail="Debe indicar al menos un módulo en module_ids.")
    valid_ids = [mid for mid in payload.module_ids if plugin_registry.get(mid)]
    if not valid_ids:
        raise HTTPException(status_code=404, detail="Ninguno de los módulos indicados está registrado.")
    return start_install_batch_background(valid_ids)


@router.get("/custom")
def list_custom_modules() -> list[dict[str, Any]]:
    return [m for m in plugin_registry.list_statuses() if m["category"] == "custom"]


@router.post("/reload")
def reload_modules() -> dict[str, Any]:
    loaded = reload_custom_plugins(plugin_registry)
    return {"reloaded": loaded, "count": len(loaded)}


@router.post("/custom/upload", status_code=201)
def upload_custom_yaml_plugin(payload: UploadYAMLPluginRequest) -> dict[str, Any]:
    fname = Path(payload.filename).name
    if not (fname.endswith(".yaml") or fname.endswith(".yml")):
        raise HTTPException(status_code=400, detail="El archivo debe tener extensión .yaml o .yml")

    try:
        raw = yaml.safe_load(payload.content)
        spec = YAMLPluginSchema(**raw)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Esquema YAML inválido: {exc}") from exc

    target_dir = settings.custom_plugins_dir if settings.installed_mode else CUSTOM_PLUGINS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / fname
    target.write_text(payload.content, encoding="utf-8")
    reload_custom_plugins(plugin_registry)
    return {"status": "uploaded", "module_id": spec.module_id, "filename": fname}


@router.post("/tools/auto-scan")
@router.post("/tools/scan")
def api_auto_scan_tools() -> dict[str, Any]:
    return auto_discover_tools()


@router.post("/tools/auto-install")
def api_auto_install_tools() -> dict[str, Any]:
    return start_auto_install_background()


@router.get("/tools/install-status")
def api_install_status() -> dict[str, Any]:
    return get_install_status()


@router.get("/tools/status")
def api_tools_status() -> dict[str, Any]:
    host_os = "windows" if sys.platform == "win32" else ("macos" if sys.platform == "darwin" else "linux")
    statuses = get_all_modules_status(force_refresh=False)
    items = []
    for s in statuses:
        hint = s.get("install_hint_windows") if host_os == "windows" else s.get("install_hint_linux")
        items.append(
            {
                "module_id": s["module_id"],
                "name": s["name"],
                "description": s["description"],
                "category": s["category"],
                "supported_host_os": s.get("supported_host_os", ["windows", "linux"]),
                "supported_target_os": s.get("supported_target_os", ["any"]),
                "installed": bool(s["is_available"]),
                "resolved_path": s.get("resolved_path", ""),
                "version": s.get("version", ""),
                "installed_version": s.get("installed_version", ""),
                "latest_version": s.get("latest_version", ""),
                "update_available": bool(s.get("update_available", False)),
                "can_install": bool(s.get("can_install", False)),
                "install_method": s.get("install_method", "github"),
                "github_repo": s.get("github_repo", ""),
                "download_url": "",
                "install_hint": hint or "",
            }
        )
    return {"host_os": host_os, "tools": items}


@router.get("/recommended/{os_family}")
def get_recommended_modules(os_family: str) -> dict[str, Any]:
    from backend.core.os_profiler import OSProfiler

    recommended = OSProfiler.recommend_modules(os_family)
    return {"os_family": os_family, "recommended_modules": recommended}


@router.post("/{module_id}/install")
def install_single_module(module_id: str, sync: bool = Query(default=False)) -> dict[str, Any]:
    if not plugin_registry.get(module_id):
        raise HTTPException(status_code=404, detail=f"Módulo no registrado: {module_id}")
    if sync:
        try:
            return install_module(module_id)
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
    return start_install_module_background(module_id)


@router.put("/{module_id}/config")
def configure_module(module_id: str, payload: ToolConfigRequest) -> dict[str, Any]:
    try:
        return plugin_registry.set_tool_path(
            module_id=module_id,
            executable_path=payload.executable_path,
            is_enabled=payload.is_enabled,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@system_router.get("/api/system/update-check")
def api_system_update_check(force: bool = Query(default=False)) -> dict[str, Any]:
    return check_app_update(force_refresh=force)


@system_router.get("/api/settings/github")
def api_get_github_settings() -> dict[str, Any]:
    tok = get_github_token()
    return {"github_token": _mask_token(tok), "has_token": bool(tok)}


@system_router.put("/api/settings/github")
def api_update_github_settings(payload: GithubSettingsRequest) -> dict[str, Any]:
    current = get_github_token()
    val = (payload.github_token or "").strip()
    if val and current and (val == _mask_token(current) or val == "****"):
        val = current
    set_github_token(val)
    return {"github_token": _mask_token(val), "has_token": bool(val)}
