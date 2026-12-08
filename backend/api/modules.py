"""Endpoints REST para gestión de módulos/plugins forenses y plugins personalizados."""

from pathlib import Path
from typing import Any

import yaml
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from backend.modules.custom_loader import YAMLPluginSchema
from backend.modules.registry import CUSTOM_PLUGINS_DIR, plugin_registry, reload_custom_plugins

router = APIRouter(prefix="/api/modules", tags=["modules"])


class ToolConfigRequest(BaseModel):
    executable_path: str
    is_enabled: bool = True


class UploadYAMLPluginRequest(BaseModel):
    filename: str
    content: str


@router.get("")
def list_modules() -> list[dict[str, Any]]:
    return plugin_registry.list_statuses()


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

    CUSTOM_PLUGINS_DIR.mkdir(parents=True, exist_ok=True)
    target = CUSTOM_PLUGINS_DIR / fname
    target.write_text(payload.content, encoding="utf-8")
    reload_custom_plugins(plugin_registry)
    return {"status": "uploaded", "module_id": spec.module_id, "filename": fname}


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

import sys
from backend.core.tool_installer import auto_discover_tools, get_install_status, start_auto_install_background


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
    host_os = "windows" if sys.platform == "win32" else "linux"
    statuses = plugin_registry.list_statuses()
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
                "download_url": s.get("download_url", ""),
                "install_hint": hint or "",
            }
        )
    return {"host_os": host_os, "tools": items}


@router.get("/recommended/{os_family}")
def get_recommended_modules(os_family: str) -> dict[str, Any]:
    from backend.core.os_profiler import OSProfiler

    recommended = OSProfiler.recommend_modules(os_family)
    return {"os_family": os_family, "recommended_modules": recommended}
