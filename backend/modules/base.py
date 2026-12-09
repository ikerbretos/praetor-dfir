"""Clase base abstracta para todos los módulos/plugins forenses de PRAETOR DFIR."""

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


_WHICH_CACHE: dict[tuple[str, str], tuple[float, Path | None]] = {}
_WHICH_LOCK = threading.Lock()
_WHICH_TTL_SECONDS = 60.0


def invalidate_which_cache() -> None:
    """Limpia la caché de resolución de ejecutables en PATH."""
    with _WHICH_LOCK:
        _WHICH_CACHE.clear()


def _which_cached(executable: str) -> Path | None:
    path_env = os.environ.get("PATH", "")
    key = (executable.lower(), path_env)
    now = time.monotonic()
    with _WHICH_LOCK:
        entry = _WHICH_CACHE.get(key)
        if entry and now < entry[0]:
            return entry[1]
    found = shutil.which(executable)
    resolved = Path(found) if found else None
    with _WHICH_LOCK:
        _WHICH_CACHE[key] = (now + _WHICH_TTL_SECONDS, resolved)
    return resolved


def get_host_os_arch() -> tuple[str, str]:
    """Devuelve (os_name, arch) normalizados: ('windows'|'linux'|'macos', 'x64'|'arm64'|'x86')."""
    if sys.platform == "win32":
        os_name = "windows"
    elif sys.platform == "darwin":
        os_name = "macos"
    else:
        os_name = "linux"

    raw_arch = (platform.machine() or "").lower()
    if raw_arch in ("amd64", "x86_64", "x64"):
        arch = "x64"
    elif raw_arch in ("arm64", "aarch64"):
        arch = "arm64"
    elif raw_arch in ("x86", "i386", "i686"):
        arch = "x86"
    else:
        arch = raw_arch or "x64"
    return os_name, arch


@dataclass
class PluginStatus:
    """Estado de disponibilidad de una herramienta CLI."""

    module_id: str
    name: str
    category: str
    description: str
    executable_name: str
    download_url: str
    is_available: bool
    resolved_path: str = ""
    version: str = ""
    supported_host_os: list[str] = field(default_factory=lambda: ["windows", "linux"])
    supported_target_os: list[str] = field(default_factory=lambda: ["any"])
    install_hint_windows: str = ""
    install_hint_linux: str = ""
    github_repo: str = ""
    asset_pattern: str = ""
    install_method: str = "github"
    direct_url: str = ""


@dataclass
class PluginRunResult:
    """Resultado normalizado de la ejecución de un plugin."""

    module_id: str
    success: bool
    command: str = ""
    records_ingested: int = 0
    output_files: list[str] = field(default_factory=list)
    error_message: str = ""
    skipped: bool = False
    skip_reason: str = ""


class ForensicPlugin(ABC):
    """Interfaz base que debe implementar todo módulo forense en backend/modules/."""

    module_id: str = ""
    name: str = ""
    category: str = ""
    description: str = ""
    executable_name: str = ""
    download_url: str = ""
    github_repo: str = ""
    asset_pattern: str = ""
    asset_patterns: dict[str, str] = {}
    direct_url: str = ""
    install_method: str = "github"  # github | direct_url | pip | builtin
    pip_package: str = ""
    version_args: list[str] = ["--version"]

    # Metadatos declarativos para generación dinámica de informes
    report_category: str = "Otros Artefactos"
    report_priority: int = 2
    is_raw_filesystem: bool = False
    supported_host_os: list[str] = ["windows", "linux"]
    supported_target_os: list[str] = ["any"]
    install_hint_windows: str = ""
    install_hint_linux: str = ""

    def get_asset_pattern(self, os_name: str | None = None, arch: str | None = None) -> str:
        """Devuelve la regex de asset para el SO y arquitectura indicados."""
        host_os, host_arch = get_host_os_arch()
        os_key = (os_name or host_os).lower()
        arch_key = (arch or host_arch).lower()
        patterns = getattr(self, "asset_patterns", None) or {}
        for key in (f"{os_key}_{arch_key}", os_key, "any"):
            if key in patterns and patterns[key]:
                return patterns[key]
        return self.asset_pattern

    def get_effective_executable_name(self) -> str:
        """Devuelve el nombre del ejecutable adaptado al SO actual."""
        exe = self.executable_name
        if not exe:
            return ""
        if sys.platform != "win32" and exe.lower().endswith(".exe"):
            return exe[:-4]
        return exe

    def format_human_event(self, artifact: dict[str, Any]) -> str:
        """Formatea un artefacto como frase legible para informes periciales."""
        ts_raw = artifact.get("timestamp_utc") or ""
        fecha = "Fecha desconocida"
        if ts_raw:
            try:
                dt = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                fecha = dt.astimezone(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")
            except Exception:
                fecha = ts_raw

        raw: dict[str, Any] = {}
        try:
            raw = json.loads(artifact.get("raw_json") or "{}")
        except Exception:
            pass

        path = raw.get("FileName") or raw.get("SourceFile") or raw.get("LocalPath") or artifact.get("path") or artifact.get("name") or ""
        user = artifact.get("user") or ""
        if not user and path:
            m = re.search(r"[/\\]Users[/\\]([^/\\]+)[/\\]", path, re.IGNORECASE)
            if m:
                user = m.group(1)

        summary = artifact.get("summary") or path
        if user:
            return f"El día {fecha}, el usuario {user} registró: {summary}"
        return f"El día {fecha}: {summary}"

    def resolve_executable(self, custom_path: str | None = None) -> Path | None:
        """Resuelve la ruta del ejecutable buscando en custom_path o en el PATH cacheado."""
        if custom_path:
            p = Path(custom_path)
            if p.is_file():
                return p
        eff_name = self.get_effective_executable_name()
        for candidate in dict.fromkeys(x for x in (eff_name, self.executable_name) if x):
            found = _which_cached(candidate)
            if found:
                return found
        return None

    def _build_status(
        self,
        is_available: bool,
        resolved_path: str = "",
        version: str = "",
        executable_name: str | None = None,
        install_hint_windows: str | None = None,
        install_hint_linux: str | None = None,
    ) -> PluginStatus:
        return PluginStatus(
            module_id=self.module_id,
            name=self.name,
            category=self.category,
            description=self.description,
            executable_name=executable_name or self.get_effective_executable_name() or self.executable_name,
            download_url=self.download_url,
            is_available=is_available,
            resolved_path=resolved_path,
            version=version,
            supported_host_os=list(self.supported_host_os),
            supported_target_os=list(self.supported_target_os),
            install_hint_windows=install_hint_windows if install_hint_windows is not None else self.install_hint_windows,
            install_hint_linux=install_hint_linux if install_hint_linux is not None else self.install_hint_linux,
            github_repo=self.github_repo,
            asset_pattern=self.get_asset_pattern(),
            install_method=self.install_method,
            direct_url=self.direct_url,
        )

    def check_availability(self, custom_path: str | None = None, detect_version: bool = False) -> PluginStatus:
        """Comprueba si el binario está disponible sin invocar subprocesos salvo detect_version=True."""
        resolved = self.resolve_executable(custom_path)
        if not resolved:
            return self._build_status(is_available=False)

        version_str = ""
        if resolved.stem.lower().startswith("python"):
            version_str = f"Python {platform.python_version()}"
        elif detect_version:
            try:
                from backend.modules.common import hidden_subprocess_kwargs
                proc = subprocess.run(
                    [str(resolved), *self.version_args],
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=5,
                    **hidden_subprocess_kwargs(),
                )
                raw_out = (proc.stdout or proc.stderr or "").strip()
                version_str = raw_out.splitlines()[0][:120] if raw_out else "detectada"
            except Exception:
                version_str = "detectada"

        return self._build_status(
            is_available=True,
            resolved_path=str(resolved),
            version=version_str,
        )

    @abstractmethod
    def run(
        self,
        case_db_path: Path,
        evidence_path: Path,
        output_dir: Path,
        actor: str = "system",
        **kwargs: Any,
    ) -> PluginRunResult:
        """Ejecuta el módulo sobre una evidencia e ingiere los resultados en case_db_path."""
