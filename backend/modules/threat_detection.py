"""Módulos de detección de amenazas: Hayabusa (Sigma), Chainsaw (Sigma) y YARA."""

import json
from pathlib import Path
from typing import Any

from backend.modules.base import ForensicPlugin, PluginRunResult, PluginStatus
from backend.modules.common import (
    finish_module_run,
    insert_alerts_batch,
    insert_artifacts_batch,
    parse_csv_rows,
    run_cli_command,
    start_module_run,
)

SEVERITY_MAP = {
    "crit": "critical",
    "critical": "critical",
    "high": "high",
    "med": "medium",
    "medium": "medium",
    "low": "low",
    "info": "info",
    "informational": "info",
}


def _norm_sev(val: str) -> str:
    return SEVERITY_MAP.get((val or "info").strip().lower(), "medium")


class HayabusaPlugin(ForensicPlugin):
    report_category = "Alertas Sigma y YARA"
    report_priority = 1
    supported_host_os = ["windows", "linux", "macos"]
    supported_target_os = ["windows"]
    module_id = "hayabusa"
    name = "Hayabusa (Reglas Sigma)"
    category = "threat_detection"
    description = "Detección rápida de amenazas en Event Logs (.evtx) mediante reglas Sigma."
    executable_name = "hayabusa.exe"
    download_url = ""
    github_repo = "Yamato-Security/hayabusa"
    install_method = "github"
    asset_pattern = r"hayabusa-.*-win-x64(?!-live-response).*\.zip$"
    asset_patterns = {
        "windows_x64": r"hayabusa-.*-win-x64(?!-live-response).*\.zip$",
        "windows_x86": r"hayabusa-.*-win-x86.*\.zip$",
        "linux_x64": r"hayabusa-.*-linux-x64.*\.tar\.gz$",
        "linux_arm64": r"hayabusa-.*-linux-aarch64.*\.tar\.gz$",
        "macos": r"hayabusa-.*-macos.*\.tar\.gz$",
        "any": r"hayabusa-.*-win-x64.*\.zip$",
    }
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
            return PluginRunResult(module_id=self.module_id, success=False, error_message="Hayabusa no encontrado.")

        out_csv = output_dir / "hayabusa_results.csv"
        out_csv.parent.mkdir(parents=True, exist_ok=True)
        evtx_files = [evidence_path] if (evidence_path.is_file() and evidence_path.suffix.lower() == ".evtx") else (list(evidence_path.rglob("*.evtx")) if evidence_path.is_dir() else [])
        if not evtx_files:
            return PluginRunResult(module_id=self.module_id, success=True, skipped=True, skip_reason="No existen archivos .evtx en la evidencia.")
        flag = "-d" if evidence_path.is_dir() else "-f"
        cmd = [str(exe), "dfir-timeline", flag, str(evidence_path), "-o", str(out_csv), "--no-wizard", "-w"]
        run_id = start_module_run(case_db_path, self.module_id, evidence_id, " ".join(cmd))
        try:
            rc, out, err, cmd_str = run_cli_command(cmd)
            if rc != 0 and "unrecognized subcommand" in (err + out).lower():
                cmd[1] = "csv-timeline"
                rc, out, err, cmd_str = run_cli_command(cmd)
            msg = (err or out or f"Exit code {rc}")[:500]
            if rc != 0:
                finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, cmd_str, msg, actor=actor)
                return PluginRunResult(module_id=self.module_id, success=False, command=cmd_str, error_message=msg)

            count = self.ingest_csv(case_db_path, out_csv, evidence_id=evidence_id)
            finish_module_run(case_db_path, run_id, self.module_id, "completed", count, cmd_str, actor=actor)
            return PluginRunResult(
                module_id=self.module_id, success=True, command=cmd_str, records_ingested=count, output_files=[str(out_csv)]
            )
        except Exception as exc:
            finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, error_message=str(exc), actor=actor)
            return PluginRunResult(module_id=self.module_id, success=False, error_message=str(exc))

    @staticmethod
    def ingest_csv(case_db_path: Path, csv_path: Path, evidence_id: str | None = None) -> int:
        rows = parse_csv_rows(csv_path, HayabusaPlugin._map_row)
        alerts = [
            {
                "severity": r["severity"],
                "rule_name": r["name"],
                "category": "sigma",
                "title": r["name"],
                "description": r["summary"],
                "timestamp_utc": r["timestamp_utc"],
                "raw": r["raw"],
            }
            for r in rows
            if r["severity"] in ("critical", "high", "medium")
        ]
        insert_alerts_batch(case_db_path, alerts, evidence_id=evidence_id)
        return insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id)

    @staticmethod
    def _map_row(row: dict[str, str]) -> dict[str, Any]:
        ts = row.get("Timestamp") or row.get("datetime") or ""
        title = row.get("RuleTitle") or row.get("Title") or "Sigma Match"
        level = _norm_sev(row.get("Level") or row.get("level") or "medium")
        details = row.get("Details") or row.get("EvtxFile") or ""
        return {
            "artifact_type": "sigma_detection",
            "source_module": "hayabusa",
            "timestamp_utc": ts,
            "path": row.get("EvtxFile") or "",
            "name": title,
            "host": row.get("Computer") or "",
            "summary": f"[{level.upper()}] {title}: {details}",
            "severity": level,
            "raw": dict(row),
        }


class ChainsawPlugin(ForensicPlugin):
    report_category = "Alertas Sigma y YARA"
    report_priority = 1
    supported_host_os = ["windows", "linux", "macos"]
    supported_target_os = ["windows"]
    module_id = "chainsaw"
    name = "Chainsaw (Sigma / Hunt)"
    category = "threat_detection"
    description = "Búsqueda rápida de amenazas en EVTX con reglas Sigma."
    executable_name = "chainsaw.exe"
    download_url = ""
    github_repo = "WithSecureOpenSource/chainsaw"
    install_method = "github"
    asset_pattern = r"chainsaw.*(all_platforms|x86_64-pc-windows).*\.zip$"
    asset_patterns = {
        "windows_x64": r"chainsaw.*(all_platforms|x86_64-pc-windows).*\.zip$",
        "linux_x64": r"chainsaw.*(all_platforms|x86_64-unknown-linux).*\.(tar\.gz|zip)$",
        "macos": r"chainsaw.*(all_platforms|apple-darwin).*\.(tar\.gz|zip)$",
        "any": r"chainsaw.*\.(zip|tar\.gz)$",
    }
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
            return PluginRunResult(module_id=self.module_id, success=False, error_message="Chainsaw no encontrado.")

        out_json = output_dir / "chainsaw_results.json"
        out_json.parent.mkdir(parents=True, exist_ok=True)
        evtx_files = [evidence_path] if (evidence_path.is_file() and evidence_path.suffix.lower() == ".evtx") else (list(evidence_path.rglob("*.evtx")) if evidence_path.is_dir() else [])
        if not evtx_files:
            return PluginRunResult(module_id=self.module_id, success=True, skipped=True, skip_reason="No existen archivos .evtx en la evidencia.")
        rules_dir = exe.parent / "rules"
        sigma_dir = exe.parent / "sigma"
        mapping_file = exe.parent / "mappings" / "sigma-event-logs-all.yml"
        if not mapping_file.is_file():
            mappings = list((exe.parent / "mappings").glob("*.yml")) if (exe.parent / "mappings").is_dir() else []
            mapping_file = mappings[0] if mappings else mapping_file
        rule_src = sigma_dir if sigma_dir.is_dir() else rules_dir
        if not rule_src.is_dir() or not mapping_file.is_file():
            return PluginRunResult(module_id=self.module_id, success=True, skipped=True, skip_reason="Faltan carpetas rules/mappings en tools/chainsaw/.")
        cmd = [str(exe), "hunt", str(evidence_path), "-s", str(rule_src), "--mapping", str(mapping_file), "-r", str(rules_dir if rules_dir.is_dir() else rule_src), "--json", "--output", str(out_json)]
        run_id = start_module_run(case_db_path, self.module_id, evidence_id, " ".join(cmd))
        try:
            rc, out, err, cmd_str = run_cli_command(cmd)
            msg = (err or out or f"Exit code {rc}")[:500]
            if rc != 0:
                finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, cmd_str, msg, actor=actor)
                return PluginRunResult(module_id=self.module_id, success=False, command=cmd_str, error_message=msg)

            count = self.ingest_json(case_db_path, out_json, evidence_id=evidence_id)
            finish_module_run(case_db_path, run_id, self.module_id, "completed", count, cmd_str, actor=actor)
            return PluginRunResult(
                module_id=self.module_id, success=True, command=cmd_str, records_ingested=count, output_files=[str(out_json)]
            )
        except Exception as exc:
            finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, error_message=str(exc), actor=actor)
            return PluginRunResult(module_id=self.module_id, success=False, error_message=str(exc))

    @staticmethod
    def ingest_json(case_db_path: Path, json_path: Path, evidence_id: str | None = None) -> int:
        data = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(data, list):
            return 0
        rows: list[dict[str, Any]] = []
        alerts: list[dict[str, Any]] = []
        for item in data:
            name = item.get("name") or item.get("group") or "Chainsaw Detection"
            sev = _norm_sev(item.get("level", "high"))
            ts = item.get("timestamp") or ""
            rows.append(
                {
                    "artifact_type": "sigma_detection",
                    "source_module": "chainsaw",
                    "timestamp_utc": ts,
                    "name": name,
                    "summary": f"[{sev.upper()}] {name}",
                    "severity": sev,
                    "raw": item,
                }
            )
            alerts.append(
                {
                    "severity": sev,
                    "rule_name": name,
                    "category": "sigma",
                    "title": name,
                    "description": f"Detección Chainsaw: {name}",
                    "timestamp_utc": ts,
                    "raw": item,
                }
            )
        insert_alerts_batch(case_db_path, alerts, evidence_id=evidence_id)
        return insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id)


class YaraPlugin(ForensicPlugin):
    report_category = "Alertas Sigma y YARA"
    report_priority = 1
    supported_host_os = ["windows", "linux", "macos"]
    supported_target_os = ["any"]
    module_id = "yara"
    name = "YARA Scanner"
    category = "threat_detection"
    description = "Escaneo de archivos sospechosos o extraídos contra reglas YARA locales."
    executable_name = "yara64.exe"
    download_url = ""
    github_repo = "VirusTotal/yara"
    install_method = "github"
    pip_package = "yara-python"
    asset_pattern = r"yara-.*-win64\.zip$"
    asset_patterns = {
        "windows_x64": r"yara-.*-win64\.zip$",
        "windows_x86": r"yara-.*-win32\.zip$",
        "linux": r"yara-.*\.tar\.gz$",
        "macos": r"yara-.*\.tar\.gz$",
        "any": r"yara-.*-win64\.zip$",
    }
    version_args = ["--version"]

    def check_availability(self, custom_path: str | None = None) -> PluginStatus:
        try:
            import yara  # type: ignore  # noqa: F401
            ver = getattr(yara, "__version__", "") or "yara-python instalado"
            return self._build_status(
                is_available=True,
                resolved_path="yara-python",
                version=f"v{ver}" if ver and ver[0].isdigit() else ver,
                executable_name="yara-python",
            )
        except ImportError:
            return super().check_availability(custom_path)

    def run(
        self,
        case_db_path: Path,
        evidence_path: Path,
        output_dir: Path,
        actor: str = "system",
        **kwargs: Any,
    ) -> PluginRunResult:
        from backend.core.config import settings
        evidence_id = kwargs.get("evidence_id")
        default_yar = settings.tools_dir / "yara_rules" / "default_dfir.yar"
        rules_path = kwargs.get("rules_path") or (str(default_yar) if default_yar.is_file() else None)
        if not rules_path or not Path(rules_path).exists():
            return PluginRunResult(module_id=self.module_id, success=False, error_message="Reglas YARA no encontradas.")

        run_id = start_module_run(case_db_path, self.module_id, evidence_id, f"yara {rules_path} {evidence_path}")
        try:
            import yara  # type: ignore

            rules = yara.compile(filepath=str(rules_path))
            targets = [evidence_path] if evidence_path.is_file() else [p for p in evidence_path.rglob("*") if p.is_file()]
            rows: list[dict[str, Any]] = []
            alerts: list[dict[str, Any]] = []

            for t in targets:
                try:
                    matches = rules.match(str(t))
                except Exception:
                    continue
                for m in matches:
                    rows.append(
                        {
                            "artifact_type": "yara_match",
                            "source_module": "yara",
                            "path": str(t),
                            "name": m.rule,
                            "summary": f"Coincidencia YARA '{m.rule}' en {t.name}",
                            "severity": "high",
                            "raw": {"rule": m.rule, "tags": list(m.tags), "file": str(t)},
                        }
                    )
                    alerts.append(
                        {
                            "severity": "high",
                            "rule_name": m.rule,
                            "category": "yara",
                            "title": f"Coincidencia YARA: {m.rule}",
                            "description": f"Archivo {t} coincide con regla YARA {m.rule}",
                            "raw": {"rule": m.rule, "file": str(t)},
                        }
                    )

            insert_alerts_batch(case_db_path, alerts, evidence_id=evidence_id)
            count = insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id, add_to_timeline=False)
            finish_module_run(case_db_path, run_id, self.module_id, "completed", count, actor=actor)
            return PluginRunResult(module_id=self.module_id, success=True, records_ingested=count)
        except ImportError:
            exe = self.resolve_executable(kwargs.get("custom_path"))
            if not exe:
                finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, error_message="Ni yara-python ni yara64.exe disponibles", actor=actor)
                return PluginRunResult(module_id=self.module_id, success=False, error_message="YARA no disponible.")
            cmd = [str(exe), "-r", str(rules_path), str(evidence_path)]
            rc, out, err, cmd_str = run_cli_command(cmd)
            if rc != 0:
                finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, cmd_str, err[:500], actor=actor)
                return PluginRunResult(module_id=self.module_id, success=False, command=cmd_str, error_message=err[:500])
            rows = []
            for line in out.splitlines():
                parts = line.strip().split(" ", 1)
                if len(parts) == 2:
                    rows.append(
                        {
                            "artifact_type": "yara_match",
                            "source_module": "yara",
                            "path": parts[1],
                            "name": parts[0],
                            "summary": f"Coincidencia YARA '{parts[0]}' en {parts[1]}",
                            "severity": "high",
                            "raw": {"rule": parts[0], "file": parts[1]},
                        }
                    )
            count = insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id, add_to_timeline=False)
            finish_module_run(case_db_path, run_id, self.module_id, "completed", count, cmd_str, actor=actor)
            return PluginRunResult(module_id=self.module_id, success=True, command=cmd_str, records_ingested=count)


