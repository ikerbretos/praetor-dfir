"""Módulo de Súper Línea de Tiempo con Plaso (log2timeline / psort)."""

from pathlib import Path
from typing import Any

from backend.modules.base import ForensicPlugin, PluginRunResult
from backend.modules.common import (
    finish_module_run,
    insert_artifacts_batch,
    parse_csv_rows,
    run_cli_command,
    start_module_run,
)


class PlasoPlugin(ForensicPlugin):
    report_category = "Súper Línea de Tiempo (Plaso)"
    report_priority = 3
    supported_host_os = ["windows", "linux", "macos"]
    supported_target_os = ["any"]
    module_id = "plaso"
    name = "Plaso (Super Timeline)"
    category = "timeline"
    description = "Generación de súper línea de tiempo multiplataforma con log2timeline y psort."
    executable_name = "log2timeline.exe"
    download_url = ""
    github_repo = "log2timeline/plaso"
    install_method = "github"
    asset_pattern = r"plaso-.*\.(zip|tar\.gz)$"
    asset_patterns = {"any": r"plaso-.*\.(zip|tar\.gz)$"}
    version_args = ["--version"]

    def run(
        self,
        case_db_path: Path,
        evidence_path: Path,
        output_dir: Path,
        actor: str = "system",
        **kwargs: Any,
    ) -> PluginRunResult:
        evidence_id = kwargs.get("evidence_id")
        exe = self.resolve_executable(kwargs.get("custom_path"))
        if not exe:
            return PluginRunResult(module_id=self.module_id, success=False, error_message="Plaso (log2timeline) no encontrado.")

        plaso_file = output_dir / "timeline.plaso"
        csv_file = output_dir / "plaso_timeline.csv"
        plaso_file.parent.mkdir(parents=True, exist_ok=True)
        cmd_l2t = [str(exe), "--storage-file", str(plaso_file), str(evidence_path)]
        run_id = start_module_run(case_db_path, self.module_id, evidence_id, " ".join(cmd_l2t))
        try:
            rc, _out, err, cmd_str = run_cli_command(cmd_l2t)
            if rc != 0:
                finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, cmd_str, err[:500], actor=actor)
                return PluginRunResult(module_id=self.module_id, success=False, command=cmd_str, error_message=err[:500])

            psort_exe = kwargs.get("psort_path") or "psort.exe"
            run_cli_command([str(psort_exe), "-o", "l2tcsv", "-w", str(csv_file), str(plaso_file)])
            count = self.ingest_l2tcsv(case_db_path, csv_file, evidence_id=evidence_id) if csv_file.is_file() else 0
            finish_module_run(case_db_path, run_id, self.module_id, "completed", count, cmd_str, actor=actor)
            return PluginRunResult(module_id=self.module_id, success=True, command=cmd_str, records_ingested=count)
        except Exception as exc:
            finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, error_message=str(exc), actor=actor)
            return PluginRunResult(module_id=self.module_id, success=False, error_message=str(exc))

    @staticmethod
    def ingest_l2tcsv(case_db_path: Path, csv_path: Path, evidence_id: str | None = None) -> int:
        rows = parse_csv_rows(csv_path, PlasoPlugin._map_row)
        return insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id)

    @staticmethod
    def _map_row(row: dict[str, str]) -> dict[str, Any]:
        date_s = row.get("date", "")
        time_s = row.get("time", "")
        ts = f"{date_s}T{time_s}Z" if date_s and time_s else ""
        return {
            "artifact_type": f"plaso_{row.get('source', 'event').lower()}",
            "source_module": "plaso",
            "timestamp_utc": ts,
            "path": row.get("filename") or "",
            "name": row.get("sourcetype") or "plaso_event",
            "user": row.get("user") or "",
            "host": row.get("host") or "",
            "summary": row.get("desc") or row.get("short") or "Evento Plaso",
            "raw": dict(row),
        }
