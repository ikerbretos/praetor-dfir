"""Orquestador Maestro de Triage (KAPE) con ingesta automática de CSVs generados."""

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


class KapePlugin(ForensicPlugin):
    module_id = "kape"
    name = "KAPE (Kroll Artifact Parser and Extractor)"
    category = "triage"
    description = "Orquestador maestro de triage rápido y ejecución de !EZParser."
    executable_name = "kape.exe"
    download_url = "https://www.kroll.com/en/services/cyber-risk/incident-response-litigation-support/kroll-artifact-parser-extractor-kape"
    version_args = ["--help"]
    report_category = "Triage KAPE"
    report_priority = 2
    supported_host_os = ["windows"]
    supported_target_os = ["windows"]

    def run(
        self,
        case_db_path: Path,
        evidence_path: Path,
        output_dir: Path,
        actor: str = "system",
        **kwargs: Any,
    ) -> PluginRunResult:
        evidence_id = kwargs.get("evidence_id")
        custom_path = kwargs.get("custom_path")
        targets = kwargs.get("targets", "KapeTriage")
        modules = kwargs.get("modules", "!EZParser")

        exe = self.resolve_executable(custom_path)
        if not exe:
            return PluginRunResult(
                module_id=self.module_id,
                success=False,
                error_message="kape.exe no encontrado. Configura su ruta en Ajustes.",
            )

        out_triage = output_dir / "kape_triage"
        out_modules = output_dir / "kape_modules"
        out_triage.mkdir(parents=True, exist_ok=True)
        out_modules.mkdir(parents=True, exist_ok=True)

        cmd = [
            str(exe),
            "--tsource", str(evidence_path),
            "--tdest", str(out_triage),
            "--target", str(targets),
            "--msource", str(out_triage),
            "--mdest", str(out_modules),
            "--module", str(modules),
            "--gui", "false",
        ]
        run_id = start_module_run(case_db_path, self.module_id, evidence_id, " ".join(cmd))
        try:
            rc, _out, err, cmd_str = run_cli_command(cmd)
            if rc != 0:
                finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, cmd_str, err[:500], actor=actor)
                return PluginRunResult(module_id=self.module_id, success=False, command=cmd_str, error_message=err[:500])

            total_ingested = 0
            csv_files = list(out_modules.rglob("*.csv"))
            for csv_file in csv_files:
                rows = parse_csv_rows(csv_file, lambda r, src=csv_file.stem: self._map_kape_row(r, src))
                total_ingested += insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id)

            finish_module_run(case_db_path, run_id, self.module_id, "completed", total_ingested, cmd_str, actor=actor)
            return PluginRunResult(
                module_id=self.module_id,
                success=True,
                command=cmd_str,
                records_ingested=total_ingested,
                output_files=[str(p) for p in csv_files],
            )
        except Exception as exc:
            finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, error_message=str(exc), actor=actor)
            return PluginRunResult(module_id=self.module_id, success=False, error_message=str(exc))

    @staticmethod
    def _map_kape_row(row: dict[str, str], source_stem: str) -> dict[str, Any]:
        ts = (
            row.get("TimeCreated")
            or row.get("Created0x10")
            or row.get("SourceCreated")
            or row.get("LastModified")
            or row.get("Timestamp")
            or ""
        )
        path = row.get("ParentPath") or row.get("LocalPath") or row.get("TargetName") or row.get("SourceFile") or ""
        name = row.get("FileName") or row.get("Name") or row.get("ExecutableInfo") or source_stem
        return {
            "artifact_type": f"kape_{source_stem.lower()}",
            "source_module": "kape",
            "timestamp_utc": ts,
            "path": path,
            "name": name,
            "user": row.get("UserName") or row.get("User") or "",
            "host": row.get("Computer") or row.get("MachineName") or "",
            "summary": f"KAPE [{source_stem}] {name}",
            "raw": dict(row),
        }
