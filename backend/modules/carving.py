"""Módulos de carving de archivos eliminados y extracción cruda (PhotoRec y Bulk Extractor)."""

from pathlib import Path
from typing import Any

from backend.modules.base import ForensicPlugin, PluginRunResult
from backend.modules.common import (
    finish_module_run,
    insert_artifacts_batch,
    run_cli_command,
    start_module_run,
)


class PhotoRecPlugin(ForensicPlugin):
    report_category = "Archivos Eliminados"
    report_priority = 2
    supported_host_os = ["windows", "linux", "macos"]
    supported_target_os = ["any"]
    module_id = "photorec"
    name = "PhotoRec (Carving de Borrados)"
    category = "carving"
    description = "Recuperación (carving) de archivos eliminados en espacio no asignado."
    executable_name = "photorec_win.exe"
    download_url = ""
    github_repo = "cgsecurity/testdisk"
    install_method = "github"
    direct_url = "https://www.cgsecurity.org/testdisk-7.2.win64.zip"
    asset_pattern = r"testdisk-.*win64\.zip$"
    asset_patterns = {
        "windows_x64": r"testdisk-.*win64\.zip$",
        "windows_x86": r"testdisk-.*win\.zip$",
        "linux_x64": r"testdisk-.*linux.*\.tar\.bz2$",
        "macos": r"testdisk-.*mac.*\.tar\.bz2$",
        "any": r"testdisk-.*win64\.zip$",
    }
    version_args = ["/version"]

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
            return PluginRunResult(
                module_id=self.module_id,
                success=False,
                error_message="PhotoRec no encontrado. Configura su ruta en Ajustes.",
            )

        out_dir = output_dir / "photorec_carved"
        out_dir.mkdir(parents=True, exist_ok=True)
        cmd = [str(exe), "/d", str(out_dir / "recup"), "/cmd", str(evidence_path), "search"]
        run_id = start_module_run(case_db_path, self.module_id, evidence_id, " ".join(cmd))
        try:
            rc, _out, err, cmd_str = run_cli_command(cmd)
            if rc != 0:
                finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, cmd_str, err[:500], actor=actor)
                return PluginRunResult(module_id=self.module_id, success=False, command=cmd_str, error_message=err[:500])

            rows = self.scan_carved_dir(out_dir)
            count = insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id, add_to_timeline=False)
            finish_module_run(case_db_path, run_id, self.module_id, "completed", count, cmd_str, actor=actor)
            return PluginRunResult(module_id=self.module_id, success=True, command=cmd_str, records_ingested=count)
        except Exception as exc:
            finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, error_message=str(exc), actor=actor)
            return PluginRunResult(module_id=self.module_id, success=False, error_message=str(exc))

    @staticmethod
    def scan_carved_dir(out_dir: Path) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for f in out_dir.rglob("*"):
            if f.is_file():
                rows.append(
                    {
                        "artifact_type": "carved_file",
                        "source_module": "photorec",
                        "path": str(f),
                        "name": f.name,
                        "summary": f"Archivo recuperado ({f.stat().st_size} bytes)",
                        "raw": {"size_bytes": f.stat().st_size, "extension": f.suffix.lower()},
                    }
                )
        return rows


class BulkExtractorPlugin(ForensicPlugin):
    report_category = "Extracción Cruda (Bulk)"
    report_priority = 3
    supported_host_os = ["windows", "linux", "macos"]
    supported_target_os = ["any"]
    module_id = "bulk_extractor"
    name = "Bulk Extractor"
    category = "carving"
    description = "Extracción cruda de correos, URLs, IPs y metadatos."
    executable_name = "bulk_extractor.exe"
    download_url = ""
    github_repo = "simsong/bulk_extractor"
    install_method = "github"
    asset_pattern = r"bulk_extractor(?:64|.*win.*)\.exe$|bulk_extractor.*win.*\.zip$"
    asset_patterns = {
        "windows": r"bulk_extractor(?:64|.*win.*)\.exe$|bulk_extractor.*win.*\.zip$",
        "linux": r"bulk_extractor.*\.(tar\.gz|zip)$",
        "macos": r"bulk_extractor.*\.(dmg|tar\.gz|zip)$",
        "any": r"bulk_extractor.*\.(zip|tar\.gz)$",
    }
    version_args = ["-V"]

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
            return PluginRunResult(
                module_id=self.module_id,
                success=False,
                error_message="bulk_extractor no encontrado. Configura su ruta en Ajustes.",
            )

        out_dir = output_dir / "bulk_extractor"
        out_dir.mkdir(parents=True, exist_ok=True)
        cmd = [str(exe), "-o", str(out_dir), str(evidence_path)]
        run_id = start_module_run(case_db_path, self.module_id, evidence_id, " ".join(cmd))
        try:
            rc, _out, err, cmd_str = run_cli_command(cmd)
            if rc != 0:
                finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, cmd_str, err[:500], actor=actor)
                return PluginRunResult(module_id=self.module_id, success=False, command=cmd_str, error_message=err[:500])

            rows = self.parse_feature_files(out_dir)
            count = insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id, add_to_timeline=False)
            finish_module_run(case_db_path, run_id, self.module_id, "completed", count, cmd_str, actor=actor)
            return PluginRunResult(module_id=self.module_id, success=True, command=cmd_str, records_ingested=count)
        except Exception as exc:
            finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, error_message=str(exc), actor=actor)
            return PluginRunResult(module_id=self.module_id, success=False, error_message=str(exc))

    @staticmethod
    def parse_feature_files(out_dir: Path, max_per_file: int = 5000) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        targets = {"email.txt": "extracted_email", "url.txt": "extracted_url", "ip.txt": "extracted_ip"}
        for fname, atype in targets.items():
            fpath = out_dir / fname
            if not fpath.is_file():
                continue
            with fpath.open("r", encoding="utf-8", errors="replace") as f:
                count = 0
                for line in f:
                    if line.startswith("#") or not line.strip():
                        continue
                    parts = line.rstrip("\n").split("\t")
                    value = parts[1] if len(parts) > 1 else parts[0]
                    offset = parts[0] if len(parts) > 1 else ""
                    rows.append(
                        {
                            "artifact_type": atype,
                            "source_module": "bulk_extractor",
                            "name": value[:200],
                            "summary": f"{atype}: {value[:160]}",
                            "raw": {"offset": offset, "value": value},
                        }
                    )
                    count += 1
                    if count >= max_per_file:
                        break
        return rows
