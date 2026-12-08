"""Clase base abstracta para todos los módulos/plugins forenses de PRAETOR DFIR."""

import json
import re
import shutil
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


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
    version_args: list[str] = ["--version"]

    # Metadatos declarativos para generación dinámica de informes
    report_category: str = "Otros Artefactos"
    report_priority: int = 2
    is_raw_filesystem: bool = False
    supported_host_os: list[str] = ["windows", "linux"]
    supported_target_os: list[str] = ["any"]
    install_hint_windows: str = ""
    install_hint_linux: str = ""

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
        """Resuelve la ruta del ejecutable buscando en custom_path o en el PATH del sistema."""
        if custom_path:
            p = Path(custom_path)
            if p.is_file():
                return p
        if self.executable_name:
            found = shutil.which(self.executable_name)
            if found:
                return Path(found)
        return None

    def check_availability(self, custom_path: str | None = None) -> PluginStatus:
        """Comprueba si el binario está disponible y obtiene su versión."""
        resolved = self.resolve_executable(custom_path)
        if not resolved:
            return PluginStatus(
                module_id=self.module_id,
                name=self.name,
                category=self.category,
                description=self.description,
                executable_name=self.executable_name,
                download_url=self.download_url,
                is_available=False,
                supported_host_os=list(self.supported_host_os),
                supported_target_os=list(self.supported_target_os),
                install_hint_windows=self.install_hint_windows,
                install_hint_linux=self.install_hint_linux,
            )

        version_str = ""
        try:
            proc = subprocess.run(
                [str(resolved), *self.version_args],
                capture_output=True,
                text=True,
                timeout=5,
            )
            raw_out = (proc.stdout or proc.stderr or "").strip()
            version_str = raw_out.splitlines()[0][:120] if raw_out else "detectada"
        except Exception:
            version_str = "detectada"

        return PluginStatus(
            module_id=self.module_id,
            name=self.name,
            category=self.category,
            description=self.description,
            executable_name=self.executable_name,
            download_url=self.download_url,
            is_available=True,
            resolved_path=str(resolved),
            version=version_str,
            supported_host_os=list(self.supported_host_os),
            supported_target_os=list(self.supported_target_os),
            install_hint_windows=self.install_hint_windows,
            install_hint_linux=self.install_hint_linux,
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
