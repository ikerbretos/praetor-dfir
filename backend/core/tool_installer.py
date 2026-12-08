"""Instalador automático 1-Click y autodetector recursivo de herramientas DFIR (100% Python)."""

import io
import json
import shutil
import threading
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from backend.modules.registry import plugin_registry

TOOLS_DIR = Path(__file__).resolve().parent.parent.parent / "tools"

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
}
_STATE_LOCK = threading.Lock()


def _log(msg: str, progress: int | None = None, step: str | None = None) -> None:
    with _STATE_LOCK:
        INSTALL_STATE["logs"] = (INSTALL_STATE["logs"] + [msg])[-80:]
        if progress is not None:
            INSTALL_STATE["progress"] = progress
        if step is not None:
            INSTALL_STATE["step"] = step


def ensure_tool_dirs() -> None:
    """Crea automáticamente las subcarpetas estándar en tools/ y la regla YARA por defecto."""
    for sub in ("ez_tools", "hayabusa", "chainsaw", "exiftool", "kape", "volatility3", "yara_rules"):
        (TOOLS_DIR / sub).mkdir(parents=True, exist_ok=True)
    yara_file = TOOLS_DIR / "yara_rules" / "default_dfir.yar"
    if not yara_file.is_file():
        yara_file.write_text(DEFAULT_YARA_RULE, encoding="utf-8")


def auto_discover_tools() -> dict[str, Any]:
    """Escanea recursivamente tools/ y PATH, guardando todas las rutas válidas en tool_configs."""
    ensure_tool_dirs()
    found_files: dict[str, Path] = {}
    for f in TOOLS_DIR.rglob("*"):
        if f.is_file() and f.suffix.lower() in (".exe", ".py", ""):
            found_files.setdefault(f.name.lower(), f)

    updated: list[str] = []
    for status in plugin_registry.list_statuses():
        mid = status["module_id"]
        exe_name = (status.get("executable_name") or "").lower()
        if not exe_name:
            continue
        if exe_name in found_files:
            plugin_registry.set_tool_path(mid, str(found_files[exe_name]), is_enabled=True)
            updated.append(mid)
        elif status.get("is_available") and status.get("resolved_path"):
            plugin_registry.set_tool_path(mid, status["resolved_path"], is_enabled=True)
            updated.append(mid)

    with _STATE_LOCK:
        INSTALL_STATE["installed_count"] = len(updated)
    return {"scanned_files": len(found_files), "updated_modules": updated, "installed_count": len(updated)}


def _install_github_zip(repo: str, keyword: str, dest_dir: Path, exe_name: str) -> None:
    req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest", headers={"User-Agent": "PRAETOR-DFIR"})
    with urllib.request.urlopen(req, timeout=15) as r:
        data = json.loads(r.read().decode())
    for asset in data.get("assets", []):
        if keyword in asset["name"].lower() and asset["name"].lower().endswith(".zip"):
            with urllib.request.urlopen(urllib.request.Request(asset["browser_download_url"], headers={"User-Agent": "PRAETOR-DFIR"}), timeout=60) as zr:
                with zipfile.ZipFile(io.BytesIO(zr.read())) as zf:
                    zf.extractall(dest_dir)
            for f in dest_dir.rglob("*.exe"):
                if exe_name.split(".")[0] in f.name.lower():
                    shutil.copy2(f, dest_dir / exe_name)
                    break
            return


def _run_install_worker() -> None:
    try:
        ensure_tool_dirs()
        ez_dir = TOOLS_DIR / "ez_tools"
        _log("[*] Descargando Eric Zimmerman Tools (.NET 9)...", progress=10, step="Descargando EZ Tools")

        total = len(EZ_TOOLS_LIST)
        for idx, tool in enumerate(EZ_TOOLS_LIST, start=1):
            url = f"https://download.ericzimmermanstools.com/net9/{tool}.zip"
            pct = 10 + int((idx / total) * 60)
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "PRAETOR-DFIR/1.0"})
                with urllib.request.urlopen(req, timeout=25) as r:
                    data = r.read()
                with zipfile.ZipFile(io.BytesIO(data)) as zf:
                    zf.extractall(ez_dir)
                _log(f"[OK] {tool} instalado en tools/ez_tools/", progress=pct, step=f"Instalando {tool} ({idx}/{total})")
            except Exception as exc:
                _log(f"[AVISO] {tool}: {exc}", progress=pct)

        if not (TOOLS_DIR / "hayabusa" / "hayabusa.exe").is_file():
            try:
                _log("[*] Descargando Hayabusa...", progress=78, step="Descargando Hayabusa")
                _install_github_zip("Yamato-Security/hayabusa", "win-x64", TOOLS_DIR / "hayabusa", "hayabusa.exe")
                _log("[OK] Hayabusa instalado", progress=82)
            except Exception as exc:
                _log(f"[AVISO] Hayabusa: {exc}", progress=82)

        if not (TOOLS_DIR / "chainsaw" / "chainsaw.exe").is_file():
            try:
                _log("[*] Descargando Chainsaw...", progress=85, step="Descargando Chainsaw")
                _install_github_zip("WithSecureLabs/chainsaw", "x86_64-pc-windows-msvc", TOOLS_DIR / "chainsaw", "chainsaw.exe")
                _log("[OK] Chainsaw instalado", progress=88)
            except Exception as exc:
                _log(f"[AVISO] Chainsaw: {exc}", progress=88)

        _log("[*] Escaneando rutas locales y PATH...", progress=92, step="Autodetectando ejecutables")
        res = auto_discover_tools()
        _log(f"[OK] Completado: {res['installed_count']} herramientas activas.", progress=100, step="Completado")
    except Exception as exc:
        _log(f"[ERROR] {exc}", progress=100, step="Error")
    finally:
        with _STATE_LOCK:
            INSTALL_STATE["running"] = False


def start_auto_install_background() -> dict[str, Any]:
    """Inicia la instalación automática en segundo plano si no está ya corriendo."""
    with _STATE_LOCK:
        if INSTALL_STATE["running"]:
            return {"status": "already_running"}
        INSTALL_STATE["running"] = True
        INSTALL_STATE["progress"] = 5
        INSTALL_STATE["step"] = "Iniciando..."
        INSTALL_STATE["logs"] = ["[*] Iniciando instalación automática de suite forense..."]

    t = threading.Thread(target=_run_install_worker, daemon=True)
    t.start()
    return {"status": "started"}


def get_install_status() -> dict[str, Any]:
    """Devuelve una copia del estado actual de instalación."""
    with _STATE_LOCK:
        return dict(INSTALL_STATE)
