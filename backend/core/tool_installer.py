"""Gestor nativo de módulos forenses: autodetección, manifiesto, descargas GitHub Releases y actualizaciones."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import io
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from backend.core.audit import utc_now_iso
from backend.core.config import settings
from backend.core.database import get_global_db, init_global_db
from backend.core.task_runner import ws_manager
from backend.modules.base import get_host_os_arch
from backend.modules.common import hidden_subprocess_kwargs
from backend.modules.registry import plugin_registry

logger = logging.getLogger(__name__)

# Mantenido como atributo a nivel de módulo para compatibilidad con tests/monkeypatch
TOOLS_DIR: Path = settings.tools_dir

GITHUB_CACHE_TTL_SECONDS = 6 * 3600  # 6 horas (en memoria y disco)
GITHUB_ERROR_CACHE_TTL_SECONDS = 120  # 2 minutos si no hay red / fallo temporal
GITHUB_WEB_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

EZ_TOOLS_LIST = [
    "MFTECmd", "RBCmd", "LECmd", "JLECmd", "SBECmd", "RECmd",
    "WxTCmd", "PECmd", "AmcacheParser", "AppCompatCacheParser", "SrumECmd", "EvtxECmd",
]

DEFAULT_YARA_RULE = """rule DFIR_Suspicious_PowerShell_Encoded {
    meta:
        description = "Detecta comandos PowerShell codificados en Base64"
        severity = "high"
    strings:
        $s1 = "-EncodedCommand" nocase
        $s2 = "FromBase64String" nocase
        $s3 = "Invoke-Expression" nocase
    condition:
        any of them
}

rule DFIR_Mimikatz_Indicator {
    meta:
        description = "Indicadores de Mimikatz"
        severity = "critical"
    strings:
        $m1 = "sekurlsa::logonpasswords" nocase
        $m2 = "gentilkiwi" nocase
    condition:
        any of them
}
"""

INSTALL_STATE: dict[str, Any] = {
    "running": False,
    "step": "Inactivo",
    "progress": 0,
    "logs": [],
    "installed_count": 0,
    "current_module": "",
    "current_name": "",
    "current_index": 0,
    "total_count": 0,
    "completed_count": 0,
    "success_count": 0,
    "error_count": 0,
}
MODULE_INSTALL_PROGRESS: dict[str, dict[str, Any]] = {}

_STATE_LOCK = threading.Lock()
_MANIFEST_LOCK = threading.Lock()
_CACHE_LOCK = threading.Lock()
_GITHUB_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}


def get_tools_dir() -> Path:
    """Devuelve el directorio activo de herramientas/módulos."""
    return Path(TOOLS_DIR)


def get_manifest_path() -> Path:
    """Devuelve la ruta al manifiesto tools/modules_manifest.json."""
    return get_tools_dir() / "modules_manifest.json"


def get_releases_cache_path() -> Path:
    """Devuelve la ruta a la caché persistente tools/releases_cache.json."""
    return get_tools_dir() / "releases_cache.json"


def _emit_ws(payload: dict[str, Any]) -> None:
    try:
        ws_manager.emit_sync("__global__", payload)
    except Exception as exc:
        logger.debug("No se pudo emitir evento WS global: %s", exc)


def _log(msg: str, progress: int | None = None, step: str | None = None, current_module: str | None = None) -> None:
    with _STATE_LOCK:
        INSTALL_STATE["logs"] = (INSTALL_STATE["logs"] + [msg])[-120:]
        if progress is not None:
            INSTALL_STATE["progress"] = progress
        if step is not None:
            INSTALL_STATE["step"] = step
        if current_module is not None:
            INSTALL_STATE["current_module"] = current_module


def _emit_module_progress(
    module_id: str,
    status: str,
    progress: int,
    message: str,
    downloaded_bytes: int = 0,
    total_bytes: int = 0,
    installed_version: str = "",
) -> None:
    event = {
        "type": "module_install_progress",
        "module_id": module_id,
        "stage": status,
        "status": status,
        "progress": progress,
        "downloaded_bytes": downloaded_bytes,
        "total_bytes": total_bytes,
        "message": message,
        "installed_version": installed_version,
        "timestamp_utc": utc_now_iso(),
    }
    with _STATE_LOCK:
        prev = MODULE_INSTALL_PROGRESS.get(module_id)
        if prev and prev.get("status") == status and prev.get("progress") == progress and prev.get("message") == message:
            return
        MODULE_INSTALL_PROGRESS[module_id] = dict(event)
    _emit_ws(event)


def ensure_tool_dirs() -> None:
    """Crea automáticamente las subcarpetas estándar en tools/ y la regla YARA por defecto."""
    tdir = get_tools_dir()
    tdir.mkdir(parents=True, exist_ok=True)
    for sub in ("ez_tools", "hayabusa", "chainsaw", "exiftool", "volatility3", "yara_rules"):
        (tdir / sub).mkdir(parents=True, exist_ok=True)
    yara_file = tdir / "yara_rules" / "default_dfir.yar"
    if not yara_file.is_file():
        yara_file.write_text(DEFAULT_YARA_RULE, encoding="utf-8")


# ---------------------------------------------------------------------------
# Manifiesto tools/modules_manifest.json
# ---------------------------------------------------------------------------

def load_manifest() -> dict[str, Any]:
    """Lee tools/modules_manifest.json de forma segura."""
    mpath = get_manifest_path()
    with _MANIFEST_LOCK:
        if not mpath.is_file():
            return {"modules": {}}
        try:
            data = json.loads(mpath.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("modules"), dict):
                return data
        except Exception as exc:
            logger.warning("Error leyendo manifiesto %s: %s", mpath, exc)
        return {"modules": {}}


def save_manifest(data: dict[str, Any]) -> None:
    """Persiste tools/modules_manifest.json en disco."""
    mpath = get_manifest_path()
    with _MANIFEST_LOCK:
        mpath.parent.mkdir(parents=True, exist_ok=True)
        tmp = mpath.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(mpath)


def update_manifest_entry(
    module_id: str,
    installed_version: str,
    binary_path: str,
    source: str,
    installed_at: str | None = None,
) -> dict[str, Any]:
    """Actualiza o crea la entrada de un módulo en tools/modules_manifest.json."""
    data = load_manifest()
    entry = {
        "installed_version": installed_version,
        "installed_at": installed_at or utc_now_iso(),
        "binary_path": binary_path,
        "source": source,
    }
    data.setdefault("modules", {})[module_id] = entry
    save_manifest(data)
    return entry


# ---------------------------------------------------------------------------
# Versionado semántico y detección local
# ---------------------------------------------------------------------------

_SEMVER_RE = re.compile(r"v?(\d+(?:\.\d+){1,3}(?:[-+._][a-zA-Z0-9]+)?)")


def extract_version_string(raw: str) -> str:
    """Extrae una versión limpia (sin prefijo 'v') desde una cadena o salida CLI."""
    text = (raw or "").strip()
    if not text:
        return ""
    m = _SEMVER_RE.search(text)
    if not m:
        return ""
    return m.group(1).lstrip("vV")


def format_short_version(ver: str) -> str:
    """Elimina metadatos de commit/build tras '+' (ej. '2026.11.1+2612386a' -> '2026.11.1')."""
    clean = (ver or "").strip()
    if not clean:
        return ""
    return clean.split("+", 1)[0].strip()


def _version_tuple(ver: str) -> tuple[int, ...]:
    clean = extract_version_string(ver)
    if not clean:
        return ()
    numeric_part = re.split(r"[-+]", clean, maxsplit=1)[0]
    parts: list[int] = []
    for p in numeric_part.split("."):
        digits = re.match(r"^\d+", p)
        if digits:
            parts.append(int(digits.group(0)))
    return tuple(parts)


def is_newer_version(installed: str, latest: str) -> bool:
    """Devuelve True si latest > installed usando comparación numérica de versiones."""
    if not latest:
        return False
    t_latest = _version_tuple(latest)
    t_inst = _version_tuple(installed)
    if not t_latest or not t_inst:
        return False
    max_len = max(len(t_latest), len(t_inst))
    a = t_inst + (0,) * (max_len - len(t_inst))
    b = t_latest + (0,) * (max_len - len(t_latest))
    return b > a


def detect_binary_version(exe_path: Path, extra_args: list[str] | None = None) -> str:
    """Ejecuta un binario local con --version o -v (y args extra) para leer su versión."""
    if not exe_path.is_file():
        return ""
    candidates: list[list[str]] = []
    if extra_args and extra_args not in (["--help"], ["-h"]):
        candidates.append(extra_args)
    for flag in (["--version"], ["-v"], ["-V"]):
        if flag not in candidates:
            candidates.append(flag)

    for args in candidates:
        try:
            proc = subprocess.run(
                [str(exe_path), *args],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=4,
                **hidden_subprocess_kwargs(),
            )
            out = (proc.stdout or proc.stderr or "").strip()
            ver = extract_version_string(out)
            if ver:
                return ver
        except Exception as exc:
            logger.debug("No se pudo detectar versión de %s con %s: %s", exe_path, args, exc)
    return ""


def auto_discover_tools(probe_versions: bool = True) -> dict[str, Any]:
    """Escanea recursivamente tools/ y PATH, actualizando tool_configs y modules_manifest.json."""
    ensure_tool_dirs()
    tdir = get_tools_dir()
    found_files: dict[str, Path] = {}
    for f in tdir.rglob("*"):
        if f.is_file() and f.suffix.lower() in (".exe", ".py", ".dll", ""):
            found_files.setdefault(f.name.lower(), f)

    manifest = load_manifest()
    manifest_mods = manifest.setdefault("modules", {})
    manifest_changed = False
    updated: list[str] = []

    for status in plugin_registry.list_statuses():
        mid = status["module_id"]
        plugin = plugin_registry.get(mid)
        exe_name = (status.get("executable_name") or "").lower()
        eff_name = (plugin.get_effective_executable_name().lower() if plugin else exe_name)
        resolved_path: Path | None = None

        for candidate in dict.fromkeys(x for x in (eff_name, exe_name) if x):
            if candidate in found_files:
                resolved_path = found_files[candidate]
                break

        existing = manifest_mods.get(mid) or {}
        known_ver = str(existing.get("installed_version") or "").strip() or None

        if resolved_path is not None:
            plugin_registry.set_tool_path(mid, str(resolved_path), is_enabled=True, detected_version=known_ver)
            updated.append(mid)
        elif status.get("is_available") and status.get("resolved_path"):
            p_str = str(status["resolved_path"])
            if Path(p_str).is_file():
                resolved_path = Path(p_str)
            plugin_registry.set_tool_path(mid, p_str, is_enabled=True, detected_version=known_ver)
            updated.append(mid)

        # Registrar versión en manifiesto si es un binario local y no consta aún
        if resolved_path is not None and resolved_path.is_file():
            if not existing.get("installed_version") or (probe_versions and existing.get("installed_version") == "local"):
                ver = extract_version_string(status.get("version") or "")
                if not ver and probe_versions and resolved_path.suffix.lower() != ".py":
                    extra = plugin.version_args if plugin else None
                    ver = detect_binary_version(resolved_path, extra_args=extra)
                final_ver = ver or (existing.get("installed_version") or "local")
                manifest_mods[mid] = {
                    "installed_version": final_ver,
                    "installed_at": existing.get("installed_at") or utc_now_iso(),
                    "binary_path": str(resolved_path),
                    "source": existing.get("source") or "local_autodetect",
                }
                if ver:
                    plugin_registry.set_tool_path(mid, str(resolved_path), is_enabled=True, detected_version=ver)
                manifest_changed = True

    if manifest_changed:
        save_manifest(manifest)

    with _STATE_LOCK:
        INSTALL_STATE["installed_count"] = len(updated)
    return {"scanned_files": len(found_files), "updated_modules": updated, "installed_count": len(updated)}


# ---------------------------------------------------------------------------
# Configuración de GITHUB_TOKEN y cliente GitHub Releases con caché 30 min
# ---------------------------------------------------------------------------

def get_github_token() -> str:
    """Obtiene el token opcional de GitHub desde entorno, config o base de datos global."""
    env_tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if env_tok:
        return env_tok
    if settings.github_token.strip():
        return settings.github_token.strip()
    try:
        init_global_db(settings.global_db_path)
        with get_global_db(settings.global_db_path) as conn:
            row = conn.execute("SELECT value FROM app_settings WHERE key = 'github_token'").fetchone()
            if row and row["value"]:
                return str(row["value"]).strip()
    except Exception as exc:
        logger.debug("No se pudo leer github_token de app_settings: %s", exc)
    return ""


def set_github_token(token: str) -> None:
    """Guarda o limpia el token opcional de GitHub en app_settings y vacía la caché."""
    clean = (token or "").strip()
    init_global_db(settings.global_db_path)
    with get_global_db(settings.global_db_path) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO app_settings (key, value, updated_at_utc) VALUES ('github_token', ?, ?)",
            (clean, utc_now_iso()),
        )
    clear_github_cache()


def _load_releases_disk_cache() -> dict[str, Any]:
    cache_path = get_releases_cache_path()
    if not cache_path.is_file():
        return {}
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("repos"), dict):
            return data["repos"]
    except Exception as exc:
        logger.debug("No se pudo leer %s: %s", cache_path, exc)
    return {}


def _save_releases_disk_cache(repos_map: dict[str, Any]) -> None:
    cache_path = get_releases_cache_path()
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = cache_path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps({"repos": repos_map}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        tmp.replace(cache_path)
    except Exception as exc:
        logger.debug("No se pudo guardar %s: %s", cache_path, exc)


def clear_github_cache(clear_disk: bool = True) -> None:
    with _CACHE_LOCK:
        _GITHUB_CACHE.clear()
        if clear_disk:
            cpath = get_releases_cache_path()
            if cpath.is_file():
                try:
                    cpath.unlink()
                except OSError:
                    pass


def _store_release_cache(repo_clean: str, result: dict[str, Any], ttl_seconds: int, persist_disk: bool) -> None:
    now_mono = time.monotonic()
    with _CACHE_LOCK:
        _GITHUB_CACHE[repo_clean] = (now_mono + ttl_seconds, dict(result))
        if persist_disk and result.get("ok"):
            disk = _load_releases_disk_cache()
            entry = dict(result)
            entry["cached_at"] = time.time()
            disk[repo_clean] = entry
            _save_releases_disk_cache(disk)


def _get_cached_release(repo_clean: str) -> dict[str, Any] | None:
    now_mono = time.monotonic()
    now_wall = time.time()
    with _CACHE_LOCK:
        mem = _GITHUB_CACHE.get(repo_clean)
        if mem:
            expires_at, payload = mem
            if now_mono < expires_at:
                return dict(payload)

        disk = _load_releases_disk_cache()
        entry = disk.get(repo_clean)
        if isinstance(entry, dict) and entry.get("ok"):
            cached_at = float(entry.get("cached_at") or 0)
            if cached_at > 0 and (now_wall - cached_at) < GITHUB_CACHE_TTL_SECONDS:
                payload = {k: v for k, v in entry.items() if k != "cached_at"}
                remaining = max(60.0, GITHUB_CACHE_TTL_SECONDS - (now_wall - cached_at))
                _GITHUB_CACHE[repo_clean] = (now_mono + remaining, payload)
                return dict(payload)
    return None


def _build_github_headers(token: str = "") -> dict[str, str]:
    headers = {
        "User-Agent": GITHUB_WEB_USER_AGENT,
        "Accept": "application/vnd.github+json",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _http_get_with_retries(
    url: str,
    headers: dict[str, str],
    timeout: int = 12,
    retries: int = 2,
) -> tuple[str, str]:
    """Ejecuta GET siguiendo redirecciones con reintentos limpios. Devuelve (final_url, body_text)."""
    last_exc: Exception | None = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                final_url = resp.geturl() or url
                body = resp.read().decode("utf-8", errors="replace")
                return final_url, body
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code in (403, 404, 429):
                raise
        except Exception as exc:
            last_exc = exc
        if attempt + 1 < retries:
            time.sleep(0.4 * (attempt + 1))
    assert last_exc is not None
    raise last_exc


_WEB_TAG_URL_RE = re.compile(r"https?://github\.com/([^/]+/[^/]+)/releases/tag/([^/?#]+)", re.IGNORECASE)
_WEB_TAG_HREF_RE = re.compile(r'href=["\']/([^"\'/]+/[^"\'/]+)/releases/tag/([^"\'/?#]+)["\']', re.IGNORECASE)
_WEB_ASSET_HREF_RE = re.compile(r'href=["\'](/[^"\']+/releases/download/[^"\']+)["\']', re.IGNORECASE)


def _fetch_github_release_via_web(repo_clean: str) -> dict[str, Any]:
    """Resuelve la última release de GitHub por vía web pública (sin cuota de API)."""
    web_headers = {
        "User-Agent": GITHUB_WEB_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    latest_url = f"https://github.com/{repo_clean}/releases/latest"
    try:
        final_url, html_body = _http_get_with_retries(latest_url, headers=web_headers, timeout=12, retries=2)
    except Exception as exc:
        err_msg = f"Web fallback fallo ({repo_clean}): {exc}"
        logger.warning(err_msg)
        return {
            "ok": False,
            "repo": repo_clean,
            "tag_name": "",
            "version": "",
            "published_at": "",
            "html_url": "",
            "zipball_url": "",
            "body": "",
            "assets": [],
            "error": str(exc),
        }

    canon_repo = repo_clean
    raw_tag = ""
    m_url = _WEB_TAG_URL_RE.search(final_url)
    if m_url:
        canon_repo = m_url.group(1)
        raw_tag = m_url.group(2)
    else:
        m_href = _WEB_TAG_HREF_RE.search(html_body)
        if m_href:
            canon_repo = m_href.group(1)
            raw_tag = m_href.group(2)

    if not raw_tag:
        # Algunos repositorios no usan Releases y solo publican Tags
        return _fetch_github_tag_via_web(repo_clean, web_headers)

    tag = urllib.parse.unquote(raw_tag).strip()
    version = extract_version_string(tag) or tag.lstrip("vV")
    encoded_tag = urllib.parse.quote(tag, safe="")

    expanded_url = f"https://github.com/{canon_repo}/releases/expanded_assets/{encoded_tag}"
    assets: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    try:
        _, exp_html = _http_get_with_retries(expanded_url, headers=web_headers, timeout=12, retries=2)
        for href in _WEB_ASSET_HREF_RE.findall(exp_html):
            full_dl = f"https://github.com{href}"
            if full_dl in seen_urls:
                continue
            seen_urls.add(full_dl)
            fname = urllib.parse.unquote(href.rsplit("/", 1)[-1].split("?", 1)[0])
            assets.append({"name": fname, "browser_download_url": full_dl, "size": 0})
    except Exception as exc:
        logger.warning("No se pudieron expandir assets web de %s (%s): %s", canon_repo, tag, exc)

    return {
        "ok": True,
        "repo": repo_clean,
        "tag_name": tag,
        "version": version,
        "published_at": "",
        "html_url": f"https://github.com/{canon_repo}/releases/tag/{encoded_tag}",
        "zipball_url": f"https://github.com/{canon_repo}/archive/refs/tags/{encoded_tag}.zip",
        "body": "",
        "assets": assets,
        "source": "github_web",
        "error": "",
    }


def _fetch_github_tag_via_web(repo_clean: str, web_headers: dict[str, str]) -> dict[str, Any]:
    tags_url = f"https://github.com/{repo_clean}/tags"
    try:
        _, body = _http_get_with_retries(tags_url, headers=web_headers, timeout=12, retries=2)
        m_tag = re.search(
            r'href=["\']/([^"\'/]+/[^"\'/]+)/(?:releases/tag|archive/refs/tags)/([^"\'/?#]+?)(?:\.zip|\.tar\.gz)?["\']',
            body,
            re.IGNORECASE,
        )
        if m_tag:
            canon_repo = m_tag.group(1)
            tag = urllib.parse.unquote(m_tag.group(2)).strip()
            ver = extract_version_string(tag) or tag.lstrip("vV")
            encoded_tag = urllib.parse.quote(tag, safe="")
            return {
                "ok": True,
                "repo": repo_clean,
                "tag_name": tag,
                "version": ver,
                "published_at": "",
                "html_url": f"https://github.com/{canon_repo}/releases/tag/{encoded_tag}",
                "zipball_url": f"https://github.com/{canon_repo}/archive/refs/tags/{encoded_tag}.zip",
                "body": "",
                "assets": [],
                "source": "github_web_tags",
                "error": "",
            }
    except Exception as exc:
        logger.debug("Web tags fallback falló para %s: %s", repo_clean, exc)

    return {
        "ok": False,
        "repo": repo_clean,
        "tag_name": "",
        "version": "",
        "published_at": "",
        "html_url": "",
        "zipball_url": "",
        "body": "",
        "assets": [],
        "error": "Sin releases ni tags publicados",
    }


def fetch_github_latest_release(repo: str, force_refresh: bool = False) -> dict[str, Any]:
    """Resuelve la última release de GitHub (API con token o vía web sin límite) con caché de 6 h."""
    repo_clean = (repo or "").strip().strip("/")
    if not repo_clean:
        return {"ok": False, "error": "Repositorio GitHub no especificado", "version": "", "assets": []}

    if not force_refresh:
        cached = _get_cached_release(repo_clean)
        if cached is not None:
            return cached

    token = get_github_token()
    if not token:
        # Sin GITHUB_TOKEN usamos la vía web pública directamente para evitar el límite de 60 req/h
        web_res = _fetch_github_release_via_web(repo_clean)
        ttl = GITHUB_CACHE_TTL_SECONDS if web_res.get("ok") else GITHUB_ERROR_CACHE_TTL_SECONDS
        _store_release_cache(repo_clean, web_res, ttl, persist_disk=bool(web_res.get("ok")))
        return dict(web_res)

    headers = _build_github_headers(token)
    url = f"https://api.github.com/repos/{repo_clean}/releases/latest"
    try:
        _, body_text = _http_get_with_retries(url, headers=headers, timeout=10, retries=2)
        data = json.loads(body_text)
        tag = str(data.get("tag_name") or "").strip()
        version = extract_version_string(tag) or tag.lstrip("vV")
        assets = [
            {
                "name": str(a.get("name") or ""),
                "browser_download_url": str(a.get("browser_download_url") or ""),
                "size": int(a.get("size") or 0),
            }
            for a in data.get("assets", [])
            if isinstance(a, dict)
        ]
        result = {
            "ok": True,
            "repo": repo_clean,
            "tag_name": tag,
            "version": version,
            "published_at": str(data.get("published_at") or ""),
            "html_url": str(data.get("html_url") or f"https://github.com/{repo_clean}/releases"),
            "zipball_url": str(data.get("zipball_url") or ""),
            "body": str(data.get("body") or ""),
            "assets": assets,
            "source": "github_api",
            "error": "",
        }
        _store_release_cache(repo_clean, result, GITHUB_CACHE_TTL_SECONDS, persist_disk=True)
        return dict(result)
    except urllib.error.HTTPError as exc:
        if exc.code in (403, 429):
            logger.warning("GitHub API rate limit (%s) en %s; usando fallback web sin cuota.", exc.code, repo_clean)
            web_res = _fetch_github_release_via_web(repo_clean)
            ttl = GITHUB_CACHE_TTL_SECONDS if web_res.get("ok") else GITHUB_ERROR_CACHE_TTL_SECONDS
            _store_release_cache(repo_clean, web_res, ttl, persist_disk=bool(web_res.get("ok")))
            return dict(web_res)
        if exc.code == 404:
            tag_res = _fetch_github_latest_tag(repo_clean, headers)
            if tag_res["ok"]:
                _store_release_cache(repo_clean, tag_res, GITHUB_CACHE_TTL_SECONDS, persist_disk=True)
                return dict(tag_res)
        err_msg = f"HTTP {exc.code}: {exc.reason}"
        logger.warning("Error consultando GitHub Releases para %s: %s", repo_clean, err_msg)
        err_payload = {
            "ok": False,
            "repo": repo_clean,
            "tag_name": "",
            "version": "",
            "published_at": "",
            "html_url": "",
            "zipball_url": "",
            "body": "",
            "assets": [],
            "error": err_msg,
        }
        _store_release_cache(repo_clean, err_payload, GITHUB_ERROR_CACHE_TTL_SECONDS, persist_disk=False)
        return dict(err_payload)
    except Exception as exc:
        logger.warning("Fallo API GitHub para %s (%s); intentando fallback web.", repo_clean, exc)
        web_res = _fetch_github_release_via_web(repo_clean)
        ttl = GITHUB_CACHE_TTL_SECONDS if web_res.get("ok") else GITHUB_ERROR_CACHE_TTL_SECONDS
        _store_release_cache(repo_clean, web_res, ttl, persist_disk=bool(web_res.get("ok")))
        return dict(web_res)


def _fetch_github_latest_tag(repo_clean: str, headers: dict[str, str]) -> dict[str, Any]:
    url = f"https://api.github.com/repos/{repo_clean}/tags?per_page=1"
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=10) as resp:
            tags = json.loads(resp.read().decode("utf-8", errors="replace"))
        if isinstance(tags, list) and tags:
            tag = str(tags[0].get("name") or "").strip()
            ver = extract_version_string(tag) or tag.lstrip("vV")
            return {
                "ok": True,
                "repo": repo_clean,
                "tag_name": tag,
                "version": ver,
                "published_at": "",
                "html_url": f"https://github.com/{repo_clean}/releases/tag/{tag}",
                "zipball_url": str(tags[0].get("zipball_url") or ""),
                "body": "",
                "assets": [],
                "error": "",
            }
    except Exception as exc:
        logger.debug("Fallback de tags falló para %s: %s", repo_clean, exc)
    return {"ok": False, "error": "Sin releases ni tags", "version": "", "assets": []}


# ---------------------------------------------------------------------------
# Descarga segura y extracción limpia en tools/{module_id}/
# ---------------------------------------------------------------------------

def select_release_asset(assets: list[dict[str, Any]], pattern: str) -> dict[str, Any] | None:
    """Selecciona el primer asset cuyo nombre coincida con la regex pattern."""
    if not assets or not pattern:
        return None
    try:
        rx = re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        logger.warning("Regex inválida de asset '%s': %s", pattern, exc)
        return None
    for asset in assets:
        name = str(asset.get("name") or "")
        if rx.search(name):
            return asset
    return None


def _flatten_single_subdir(staging_dir: Path) -> Path:
    entries = [p for p in staging_dir.iterdir() if p.name != "__MACOSX"]
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return staging_dir


def _copy_tree_contents(src_dir: Path, dest_dir: Path) -> None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    for item in src_dir.iterdir():
        target = dest_dir / item.name
        if item.is_dir():
            if target.exists():
                shutil.rmtree(target, ignore_errors=True)
            shutil.copytree(item, target)
        else:
            shutil.copy2(item, target)


def safe_extract_zip(archive_path: Path, dest_dir: Path) -> None:
    """Extrae un archivo .zip validando contra Zip Slip y limpiando carpeta contenedora única."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=str(dest_dir)) as tmp:
        staging = Path(tmp).resolve()
        with zipfile.ZipFile(archive_path, "r") as zf:
            for member in zf.infolist():
                target = (staging / member.filename).resolve()
                if not target.is_relative_to(staging):
                    raise ValueError(f"Entrada ZIP insegura (Path Traversal): {member.filename}")
            zf.extractall(staging)
        content_root = _flatten_single_subdir(staging)
        _copy_tree_contents(content_root, dest_dir)


def safe_extract_tar(archive_path: Path, dest_dir: Path) -> None:
    """Extrae .tar.gz/.tar.bz2 validando contra Path Traversal."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=str(dest_dir)) as tmp:
        staging = Path(tmp).resolve()
        with tarfile.open(archive_path, "r:*") as tf:
            for member in tf.getmembers():
                target = (staging / member.name).resolve()
                if not target.is_relative_to(staging):
                    raise ValueError(f"Entrada TAR insegura (Path Traversal): {member.name}")
            tf.extractall(staging)
        content_root = _flatten_single_subdir(staging)
        _copy_tree_contents(content_root, dest_dir)


def _download_file(url: str, dest_file: Path, module_id: str, label: str, headers: dict[str, str] | None = None) -> None:
    req_headers = {"User-Agent": GITHUB_WEB_USER_AGENT}
    if headers:
        req_headers.update(headers)
    last_exc: Exception | None = None
    for attempt in range(2):
        try:
            req = urllib.request.Request(url, headers=req_headers)
            with urllib.request.urlopen(req, timeout=120) as resp:
                total = int(resp.headers.get("Content-Length") or 0)
                downloaded = 0
                last_pct = 5
                _emit_module_progress(module_id, "downloading", 5, f"Descargando {label}...", 0, total)
                with dest_file.open("wb") as out_f:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        out_f.write(chunk)
                        downloaded += len(chunk)
                        if total > 0:
                            pct = min(75, 5 + int((downloaded / total) * 70))
                        else:
                            pct = min(70, last_pct + 2)
                        if pct > last_pct:
                            last_pct = pct
                            _emit_module_progress(
                                module_id,
                                "downloading",
                                pct,
                                f"Descargando {label}... ({downloaded // 1024} KB)",
                                downloaded,
                                total,
                            )
            return
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code in (403, 404, 429) or attempt == 1:
                raise
        except Exception as exc:
            last_exc = exc
            if attempt == 1:
                raise
        time.sleep(0.5)
    if last_exc:
        raise last_exc


def _find_installed_executable(dest_dir: Path, plugin: Any) -> Path | None:
    eff_name = plugin.get_effective_executable_name()
    orig_name = plugin.executable_name or ""
    candidates = [c for c in dict.fromkeys([eff_name, orig_name]) if c]
    for cname in candidates:
        direct = dest_dir / cname
        if direct.is_file():
            return direct
    for cname in candidates:
        stem = Path(cname).stem.lower()
        for f in dest_dir.rglob("*"):
            if f.is_file() and f.name.lower() == cname.lower():
                return f
            if f.is_file() and f.stem.lower() == stem and f.suffix.lower() in (".exe", ".py", ""):
                return f
    for f in dest_dir.rglob("*.exe"):
        if f.is_file():
            return f
    return None


def _resolve_exiftool_download(host_os: str, host_arch: str) -> tuple[str, str]:
    """Resuelve dinámicamente la URL de descarga directa y versión actual desde exiftool.org."""
    is_x86 = host_os == "windows" and "86" in host_arch and "64" not in host_arch
    suffix = "32.zip" if is_x86 else "64.zip"
    ver = ""
    try:
        req = urllib.request.Request("https://exiftool.org/", headers={"User-Agent": "PRAETOR-DFIR/1.0"})
        with urllib.request.urlopen(req, timeout=12) as r:
            html = r.read().decode("utf-8", errors="replace")
        # 1. URL completa publicada en la web (SourceForge o espejo directo)
        full_match = re.search(rf"(https?://[^\s\"'<>]*exiftool-(\d+(?:\.\d+)+)_{re.escape(suffix)})", html, re.IGNORECASE)
        if full_match:
            url = full_match.group(1)
            ver = full_match.group(2)
            if "sourceforge.net/projects/" in url and not url.endswith("/download"):
                url = f"{url}/download"
            return url, ver
        # 2. Enlace relativo en exiftool.org
        rel_match = re.search(rf"exiftool-(\d+(?:\.\d+)+)_{re.escape(suffix)}", html, re.IGNORECASE)
        if rel_match:
            ver = rel_match.group(1)
            return f"https://exiftool.org/exiftool-{ver}_{suffix}", ver
    except Exception:
        pass

    try:
        req = urllib.request.Request("https://exiftool.org/ver.txt", headers={"User-Agent": "PRAETOR-DFIR/1.0"})
        with urllib.request.urlopen(req, timeout=8) as r:
            txt = r.read().decode("utf-8", errors="replace").strip()
            if re.match(r"^\d+(?:\.\d+)+$", txt):
                ver = txt
    except Exception:
        pass
    if ver:
        return f"https://sourceforge.net/projects/exiftool/files/exiftool-{ver}_{suffix}/download", ver
    return "", ""


def install_module(module_id: str) -> dict[str, Any]:
    """Instala o actualiza un módulo forense directamente en tools/{module_id}/."""
    plugin = plugin_registry.get(module_id)
    if not plugin:
        raise ValueError(f"Módulo no registrado: {module_id}")

    ensure_tool_dirs()
    dest_dir = get_tools_dir() / module_id
    dest_dir.mkdir(parents=True, exist_ok=True)

    if plugin.install_method == "builtin":
        status = plugin.check_availability()
        _emit_module_progress(module_id, "completed", 100, f"{plugin.name} integrado nativamente.", installed_version=status.version)
        return {"status": "installed", "module_id": module_id, "installed_version": status.version, "binary_path": status.resolved_path}

    host_os, host_arch = get_host_os_arch()
    pattern = plugin.get_asset_pattern(host_os, host_arch)

    try:
        download_url = ""
        asset_name = ""
        version_str = ""
        source_label = ""
        headers: dict[str, str] = {}

        if plugin.install_method == "pip":
            return _install_via_pip(module_id, plugin)

        release_info: dict[str, Any] = {}
        if plugin.github_repo and plugin.install_method == "github":
            _emit_module_progress(module_id, "downloading", 2, f"Resolviendo release en GitHub ({plugin.github_repo})...")
            release_info = fetch_github_latest_release(plugin.github_repo, force_refresh=False)
            version_str = str(release_info.get("version") or "")
            if release_info.get("ok"):
                matched = select_release_asset(release_info.get("assets") or [], pattern)
                if matched:
                    download_url = str(matched["browser_download_url"])
                    asset_name = str(matched["name"])
                    source_label = f"github:{plugin.github_repo}"
                elif module_id == "mac_apt" and release_info.get("zipball_url"):
                    download_url = str(release_info["zipball_url"])
                    asset_name = f"mac_apt-{version_str or 'latest'}.zip"
                    source_label = f"github:{plugin.github_repo}"
                    tok = get_github_token()
                    if tok and "api.github.com" in download_url:
                        headers = _build_github_headers(tok)

        if not download_url and module_id == "exiftool" and host_os == "windows":
            resolved_url, ver_resolved = _resolve_exiftool_download(host_os, host_arch)
            if resolved_url:
                download_url = resolved_url
                version_str = ver_resolved or version_str
                asset_name = f"exiftool-{version_str or 'latest'}_64.zip"
                source_label = f"direct:{download_url}"
                if "sourceforge.net" in download_url:
                    headers["User-Agent"] = "Wget/1.21.4"

        if not download_url and plugin.direct_url:
            raw_direct = plugin.direct_url
            if "{version}" in raw_direct:
                _, ver_resolved = _resolve_exiftool_download(host_os, host_arch)
                if not ver_resolved:
                    raise RuntimeError("No se pudo resolver la versión actual para descargar ExifTool.")
                version_str = ver_resolved
                raw_direct = raw_direct.format(version=ver_resolved)
            download_url = raw_direct
            asset_name = Path(download_url.split("?", 1)[0]).name or f"{module_id}.zip"
            source_label = f"direct:{download_url}"

        if not download_url and plugin.pip_package:
            return _install_via_pip(module_id, plugin)

        if not download_url:
            err = release_info.get("error") or f"No se encontró paquete compatible para {host_os}/{host_arch}."
            raise RuntimeError(err)

        tmp_archive = dest_dir / f".download_{asset_name}"
        try:
            _download_file(download_url, tmp_archive, module_id, asset_name, headers=headers or None)
            _emit_module_progress(module_id, "extracting", 80, f"Extrayendo en tools/{module_id}/...")

            lower_name = asset_name.lower()
            if lower_name.endswith(".zip"):
                safe_extract_zip(tmp_archive, dest_dir)
            elif lower_name.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tbz2")):
                safe_extract_tar(tmp_archive, dest_dir)
            else:
                target_bin_name = plugin.get_effective_executable_name() or asset_name
                final_bin = dest_dir / target_bin_name
                shutil.move(str(tmp_archive), str(final_bin))
                if sys.platform != "win32":
                    final_bin.chmod(0o755)
        finally:
            if tmp_archive.exists():
                tmp_archive.unlink(missing_ok=True)

        # Post-procesado específico de herramientas
        if module_id == "exiftool":
            k_exe = dest_dir / "exiftool(-k).exe"
            if not k_exe.is_file():
                k_exe = next((p for p in dest_dir.rglob("exiftool(-k).exe") if p.is_file()), k_exe)
            std_exe = dest_dir / "exiftool.exe"
            if k_exe.is_file():
                if std_exe.exists():
                    std_exe.unlink(missing_ok=True)
                shutil.move(str(k_exe), str(std_exe))
                # Asegurar exiftool_files junto a exiftool.exe si quedó dentro de subcarpeta
                if k_exe.parent != dest_dir and (k_exe.parent / "exiftool_files").is_dir() and not (dest_dir / "exiftool_files").is_dir():
                    shutil.copytree(k_exe.parent / "exiftool_files", dest_dir / "exiftool_files", dirs_exist_ok=True)

        _emit_module_progress(module_id, "extracting", 92, "Verificando binario instalado...")
        exe_path = _find_installed_executable(dest_dir, plugin)
        if exe_path and sys.platform != "win32" and exe_path.suffix.lower() != ".exe":
            try:
                exe_path.chmod(0o755)
            except OSError:
                pass

        resolved_str = str(exe_path) if exe_path else str(dest_dir)
        if not version_str and exe_path:
            version_str = detect_binary_version(exe_path, extra_args=plugin.version_args)
        if not version_str:
            version_str = "instalado"
        if exe_path:
            plugin_registry.set_tool_path(module_id, resolved_str, is_enabled=True, detected_version=version_str)

        update_manifest_entry(
            module_id=module_id,
            installed_version=version_str,
            binary_path=resolved_str,
            source=source_label or f"github:{plugin.github_repo}",
        )
        _emit_module_progress(
            module_id,
            "completed",
            100,
            f"{plugin.name} instalado (v{version_str}).",
            installed_version=version_str,
        )
        return {
            "status": "installed",
            "module_id": module_id,
            "installed_version": version_str,
            "binary_path": resolved_str,
            "source": source_label,
        }
    except Exception as exc:
        logger.error("Error instalando módulo %s: %s", module_id, exc)
        _emit_module_progress(module_id, "error", 0, f"Error instalando {module_id}: {exc}")
        raise


def _install_via_pip(module_id: str, plugin: Any) -> dict[str, Any]:
    pkg = plugin.pip_package or module_id
    _emit_module_progress(module_id, "downloading", 25, f"Instalando paquete Python {pkg}...")
    proc = subprocess.run(
        [sys.executable, "-m", "pip", "install", "--upgrade", pkg],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=300,
        **hidden_subprocess_kwargs(),
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"pip exit {proc.returncode}")[-400:]
        raise RuntimeError(f"pip install {pkg} falló: {err}")

    ver = ""
    try:
        import importlib.metadata as importlib_meta
        ver = importlib_meta.version(pkg)
    except Exception:
        ver = "instalado"

    update_manifest_entry(
        module_id=module_id,
        installed_version=ver,
        binary_path=pkg,
        source=f"pip:{pkg}",
    )
    _emit_module_progress(module_id, "completed", 100, f"{plugin.name} instalado (v{ver}).", installed_version=ver)
    return {"status": "installed", "module_id": module_id, "installed_version": ver, "binary_path": pkg, "source": f"pip:{pkg}"}


# ---------------------------------------------------------------------------
# Estado unificado de módulos y actualización de la aplicación
# ---------------------------------------------------------------------------

def get_all_modules_status(force_refresh: bool = False, check_remote: bool = False) -> list[dict[str, Any]]:
    """Devuelve el estado completo de módulos. Sin check_remote=True lee solo caché local (<50 ms)."""
    statuses = plugin_registry.list_statuses()
    manifest = load_manifest().get("modules", {})

    # Solo consultar GitHub Releases para módulos que realmente descargan/actualizan desde GitHub
    # (excluye builtin y direct_url como las 12 EZ Tools o ExifTool)
    repos_to_fetch = sorted(
        {
            str(s.get("github_repo") or "").strip()
            for s in statuses
            if s.get("github_repo") and s.get("install_method") in ("github", "pip")
        }
    )

    releases_by_repo: dict[str, dict[str, Any]] = {}
    if check_remote or force_refresh:
        if repos_to_fetch:
            with ThreadPoolExecutor(max_workers=8) as pool:
                futs = {pool.submit(fetch_github_latest_release, repo, force_refresh): repo for repo in repos_to_fetch}
                for fut in as_completed(futs):
                    repo = futs[fut]
                    try:
                        releases_by_repo[repo] = fut.result()
                    except Exception as exc:
                        logger.warning("Error obteniendo release para %s: %s", repo, exc)
                        releases_by_repo[repo] = {"ok": False, "version": "", "error": str(exc)}
    else:
        for repo in repos_to_fetch:
            cached = _get_cached_release(repo)
            if cached is not None:
                releases_by_repo[repo] = cached

    results: list[dict[str, Any]] = []
    host_os, _ = get_host_os_arch()
    for s in statuses:
        mid = s["module_id"]
        m_entry = manifest.get(mid) or {}
        installed_ver = str(m_entry.get("installed_version") or "").strip()
        if not installed_ver and s.get("is_available"):
            installed_ver = extract_version_string(str(s.get("version") or ""))

        repo = str(s.get("github_repo") or "").strip()
        rel = releases_by_repo.get(repo, {}) if repo else {}
        latest_ver = str(rel.get("version") or "").strip()
        update_available = bool(s.get("is_available") and installed_ver and latest_ver and is_newer_version(installed_ver, latest_ver))

        install_method = str(s.get("install_method") or "github")
        can_install = install_method != "builtin" and (bool(repo) or bool(s.get("direct_url")) or install_method == "pip")

        results.append(
            {
                **s,
                "installed": bool(s["is_available"]),
                "installed_version": installed_ver,
                "installed_version_short": format_short_version(installed_ver),
                "latest_version": latest_ver,
                "latest_version_short": format_short_version(latest_ver),
                "update_available": update_available,
                "can_install": can_install,
                "host_supported": host_os in (s.get("supported_host_os") or ["windows", "linux"]),
                "manifest": m_entry,
                "release_error": rel.get("error", "") if rel else "",
            }
        )
    return results


def check_app_update(force_refresh: bool = False) -> dict[str, Any]:
    """Compara la versión local de PRAETOR DFIR con la última release en GitHub."""
    current = settings.app_version
    rel = fetch_github_latest_release(settings.github_repo, force_refresh=force_refresh)
    latest = str(rel.get("version") or "").strip()
    update_avail = bool(rel.get("ok") and latest and is_newer_version(current, latest))
    return {
        "current_version": current,
        "latest_version": latest,
        "update_available": update_avail,
        "release_url": str(rel.get("html_url") or f"https://github.com/{settings.github_repo}/releases"),
        "published_at": str(rel.get("published_at") or ""),
        "release_notes": str(rel.get("body") or "")[:1000],
        "error": str(rel.get("error") or ""),
        "checked_at": utc_now_iso(),
    }


# ---------------------------------------------------------------------------
# Cola en segundo plano (instalar uno o todos los módulos)
# ---------------------------------------------------------------------------

def start_install_module_background(module_id: str) -> dict[str, Any]:
    """Inicia la instalación/actualización de un módulo concreto en segundo plano."""
    if not plugin_registry.get(module_id):
        raise ValueError(f"Módulo no registrado: {module_id}")

    _emit_module_progress(module_id, "downloading", 1, f"Preparando instalación de {module_id}...")

    def _worker() -> None:
        try:
            install_module(module_id)
        except Exception as exc:
            logger.error("Worker de instalación falló para %s: %s", module_id, exc)

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    return {"status": "started", "module_id": module_id}


def _emit_batch_progress() -> None:
    with _STATE_LOCK:
        payload = {
            "type": "batch_install_progress",
            "running": INSTALL_STATE["running"],
            "step": INSTALL_STATE["step"],
            "progress": INSTALL_STATE["progress"],
            "current_module": INSTALL_STATE["current_module"],
            "current_name": INSTALL_STATE["current_name"],
            "current_index": INSTALL_STATE["current_index"],
            "total_count": INSTALL_STATE["total_count"],
            "completed_count": INSTALL_STATE["completed_count"],
            "success_count": INSTALL_STATE["success_count"],
            "error_count": INSTALL_STATE["error_count"],
            "timestamp_utc": utc_now_iso(),
        }
    _emit_ws(payload)


def _run_install_batch_worker(module_ids: list[str]) -> None:
    try:
        ensure_tool_dirs()
        total = max(1, len(module_ids))
        success_n = 0
        error_n = 0
        for idx, mid in enumerate(module_ids, start=1):
            plugin = plugin_registry.get(mid)
            disp_name = plugin.name if plugin else mid
            pct = int(((idx - 1) / total) * 90) + 5
            step_msg = f"Instalando {idx}/{total}: {disp_name}..."
            with _STATE_LOCK:
                INSTALL_STATE["current_index"] = idx
                INSTALL_STATE["current_name"] = disp_name
            _log(f"[*] {step_msg}", progress=pct, step=step_msg, current_module=mid)
            _emit_batch_progress()
            try:
                install_module(mid)
                success_n += 1
                _log(f"[OK] {disp_name} completado.", progress=int((idx / total) * 92))
            except Exception as exc:
                error_n += 1
                _log(f"[ERROR] {disp_name}: {exc}", progress=int((idx / total) * 92))
            with _STATE_LOCK:
                INSTALL_STATE["completed_count"] = idx
                INSTALL_STATE["success_count"] = success_n
                INSTALL_STATE["error_count"] = error_n
            _emit_batch_progress()

        _log("[*] Actualizando registro local...", progress=96, step="Actualizando registro...", current_module="")
        res = auto_discover_tools(probe_versions=False)
        final_step = f"Finalizado: {success_n} instalados, {error_n} errores" if error_n else f"Completado: {success_n}/{total} instalados"
        _log(f"[OK] {final_step} ({res['installed_count']} activos).", progress=100, step=final_step, current_module="")
    except Exception as exc:
        logger.error("Error en install-batch: %s", exc)
        _log(f"[ERROR] {exc}", progress=100, step="Error", current_module="")
    finally:
        with _STATE_LOCK:
            INSTALL_STATE["running"] = False
            INSTALL_STATE["current_module"] = ""
            INSTALL_STATE["current_name"] = ""
        _emit_batch_progress()


def start_install_batch_background(module_ids: list[str]) -> dict[str, Any]:
    """Instala o actualiza en cola la lista explícita de módulos seleccionados."""
    with _STATE_LOCK:
        if INSTALL_STATE["running"]:
            return {"status": "already_running"}

    clean_ids: list[str] = []
    seen: set[str] = set()
    for raw_id in module_ids:
        mid = str(raw_id or "").strip()
        if mid and mid not in seen and plugin_registry.get(mid):
            seen.add(mid)
            clean_ids.append(mid)

    if not clean_ids:
        return {"status": "empty", "queued": [], "total": 0}

    first_plugin = plugin_registry.get(clean_ids[0])
    first_name = first_plugin.name if first_plugin else clean_ids[0]
    with _STATE_LOCK:
        INSTALL_STATE["running"] = True
        INSTALL_STATE["progress"] = 2
        INSTALL_STATE["total_count"] = len(clean_ids)
        INSTALL_STATE["completed_count"] = 0
        INSTALL_STATE["success_count"] = 0
        INSTALL_STATE["error_count"] = 0
        INSTALL_STATE["current_index"] = 1
        INSTALL_STATE["current_module"] = clean_ids[0]
        INSTALL_STATE["current_name"] = first_name
        INSTALL_STATE["step"] = f"Instalando 1/{len(clean_ids)}: {first_name}..."
        INSTALL_STATE["logs"] = [f"[*] Iniciando cola ({len(clean_ids)} módulos)..."]
    _emit_batch_progress()

    t = threading.Thread(target=_run_install_batch_worker, args=(clean_ids,), daemon=True)
    t.start()
    return {"status": "started", "queued": clean_ids, "total": len(clean_ids)}


def start_install_all_background(only_updates_or_missing: bool = True) -> dict[str, Any]:
    """Instala o actualiza en cola todos los módulos pendientes/desactualizados."""
    statuses = get_all_modules_status(force_refresh=False, check_remote=False)
    queue: list[str] = []
    for s in statuses:
        if not s.get("can_install") or not s.get("host_supported", True):
            continue
        if only_updates_or_missing:
            if not s.get("is_available") or s.get("update_available"):
                queue.append(s["module_id"])
        else:
            queue.append(s["module_id"])

    if not queue:
        return {"status": "up_to_date", "queued": [], "total": 0}
    return start_install_batch_background(queue)


def start_auto_install_background() -> dict[str, Any]:
    """Alias compatible hacia atrás para instalar todos los módulos pendientes."""
    return start_install_all_background(only_updates_or_missing=True)


def get_install_status() -> dict[str, Any]:
    """Devuelve una copia del estado global y por módulo de instalación."""
    with _STATE_LOCK:
        state = dict(INSTALL_STATE)
        state["modules"] = {k: dict(v) for k, v in MODULE_INSTALL_PROGRESS.items()}
        return state
