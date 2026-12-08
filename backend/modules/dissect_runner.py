"""Módulo multiplataforma basado en Dissect (Fox-IT dissect.target) para Windows y Linux."""

from pathlib import Path
from typing import Any

from backend.core.database import get_case_db
from backend.modules.base import ForensicPlugin, PluginRunResult, PluginStatus
from backend.modules.common import finish_module_run, insert_artifacts_batch, start_module_run


class DissectRunnerPlugin(ForensicPlugin):
    module_id = "dissect_runner"
    name = "Dissect Target (Windows + Linux)"
    category = "dissect"
    description = "Inspección multiplataforma con Fox-IT dissect.target sobre imágenes .E01/.dd o sistemas montados (sistema, usuarios, logs)."
    executable_name = "dissect.target"
    download_url = "https://github.com/fox-it/dissect.target"
    report_category = "Información del Sistema"
    report_priority = 2
    supported_host_os = ["windows", "linux"]
    supported_target_os = ["any"]

    def check_availability(self, custom_path: str | None = None) -> PluginStatus:
        try:
            import dissect.target  # type: ignore  # noqa: F401
            ok = True
            ver = "dissect.target instalado (Python puro)"
        except ImportError:
            ok = False
            ver = ""
        return PluginStatus(
            module_id=self.module_id,
            name=self.name,
            category=self.category,
            description=self.description,
            executable_name="dissect.target",
            download_url=self.download_url,
            is_available=ok,
            resolved_path="dissect.target" if ok else "",
            version=ver,
            supported_host_os=list(self.supported_host_os),
            supported_target_os=list(self.supported_target_os),
            install_hint_windows="pip install dissect.target",
            install_hint_linux="pip install dissect.target",
        )

    def run(
        self,
        case_db_path: Path,
        evidence_path: Path,
        output_dir: Path,
        actor: str = "system",
        **kwargs: Any,
    ) -> PluginRunResult:
        evidence_id = kwargs.get("evidence_id")
        try:
            from dissect.target import Target  # type: ignore
        except ImportError:
            return PluginRunResult(
                module_id=self.module_id,
                success=True,
                skipped=True,
                skip_reason="dissect.target no instalado.",
            )

        run_id = start_module_run(case_db_path, self.module_id, evidence_id, f"dissect {evidence_path}")
        with get_case_db(case_db_path) as conn:
            conn.execute(
                "DELETE FROM timeline_events WHERE source = ? AND COALESCE(evidence_id, '') = ?",
                (self.module_id, evidence_id or ""),
            )
            conn.execute(
                "DELETE FROM artifacts WHERE source_module = ? AND COALESCE(evidence_id, '') = ?",
                (self.module_id, evidence_id or ""),
            )

        rows: list[dict[str, Any]] = []
        try:
            target = Target.open(str(evidence_path))
            os_name = str(getattr(target, "os", "") or "").strip()
            hostname = str(getattr(target, "hostname", "") or "").strip()
            version = str(getattr(target, "version", "") or "").strip()

            if os_name.lower() in ("", "default", "unknown") and not hostname:
                reason = "Dissect no detectó perfil de SO/hostname válido (perfil vacío: default)."
                finish_module_run(case_db_path, run_id, self.module_id, "skipped", 0, error_message=reason, actor=actor)
                return PluginRunResult(module_id=self.module_id, success=True, skipped=True, skip_reason=reason)

            rows.append(
                {
                    "artifact_type": "system_info",
                    "source_module": self.module_id,
                    "timestamp_utc": None,
                    "path": str(evidence_path),
                    "name": f"{os_name} {version}".strip(),
                    "host": hostname,
                    "summary": f"Dissect OS: {os_name} {version} | Host: {hostname}".strip(),
                    "raw": {
                        "os": os_name,
                        "version": version,
                        "hostname": hostname,
                        "report_category": "Información del Sistema y Cuentas",
                    },
                }
            )
            count = insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id)
            finish_module_run(case_db_path, run_id, self.module_id, "completed", count, f"dissect {evidence_path}", actor=actor)
            return PluginRunResult(module_id=self.module_id, success=True, records_ingested=count)
        except Exception as exc:
            finish_module_run(case_db_path, run_id, self.module_id, "skipped", 0, error_message=str(exc), actor=actor)
            return PluginRunResult(module_id=self.module_id, success=True, skipped=True, skip_reason=str(exc))
