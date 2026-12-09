"""Módulos avanzados: Memoria RAM (Volatility 3) y Dispositivos Móviles (ALEAPP / iLEAPP)."""

import json
from pathlib import Path
from typing import Any

from backend.modules.base import ForensicPlugin, PluginRunResult, PluginStatus
from backend.modules.common import (
    finish_module_run,
    insert_artifacts_batch,
    parse_csv_rows,
    run_cli_command,
    start_module_run,
)


class Volatility3Plugin(ForensicPlugin):
    report_category = "Memoria RAM"
    report_priority = 2
    supported_host_os = ["windows", "linux", "macos"]
    supported_target_os = ["any"]
    module_id = "volatility3"
    name = "Volatility 3 (Memoria RAM)"
    category = "memory"
    description = "Análisis de volcados de memoria RAM (.mem, .vmem, .raw): pslist, netscan, cmdline, malfind."
    executable_name = "vol.exe"
    download_url = ""
    github_repo = "volatilityfoundation/volatility3"
    install_method = "github"
    pip_package = "volatility3"
    asset_pattern = r"volatility3-.*\.(zip|tar\.gz)$"
    asset_patterns = {"any": r"volatility3-.*\.(zip|tar\.gz)$"}
    version_args = ["-h"]

    DEFAULT_WIN_PLUGINS = ["windows.pslist", "windows.netscan", "windows.cmdline", "windows.malfind"]
    DEFAULT_LINUX_PLUGINS = ["linux.pslist", "linux.bash", "linux.sockstat"]
    DEFAULT_PLUGINS = DEFAULT_WIN_PLUGINS

    def check_availability(self, custom_path: str | None = None) -> PluginStatus:
        try:
            import volatility3  # type: ignore  # noqa: F401
            ver = getattr(volatility3, "__version__", "") or "volatility3 (Python)"
            return self._build_status(
                is_available=True,
                resolved_path="volatility3",
                version=ver,
                executable_name="volatility3 (python)",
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
        evidence_id = kwargs.get("evidence_id")
        exe = self.resolve_executable(kwargs.get("custom_path"))
        if not exe:
            return PluginRunResult(module_id=self.module_id, success=False, error_message="Volatility 3 no encontrado.")

        target_os = kwargs.get("target_os", "windows")
        vol_plugins = kwargs.get("vol_plugins", self.DEFAULT_LINUX_PLUGINS if target_os == "linux" else self.DEFAULT_WIN_PLUGINS)
        run_id = start_module_run(case_db_path, self.module_id, evidence_id, f"{exe} -f {evidence_path}")
        total = 0
        try:
            for vp in vol_plugins:
                cmd = [str(exe), "-f", str(evidence_path), "-r", "json", vp]
                rc, out, _err, _cmd_str = run_cli_command(cmd)
                if rc == 0 and out.strip():
                    total += self.ingest_vol_json(case_db_path, out, vp, evidence_id=evidence_id)
            finish_module_run(case_db_path, run_id, self.module_id, "completed", total, actor=actor)
            return PluginRunResult(module_id=self.module_id, success=True, records_ingested=total)
        except Exception as exc:
            finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, error_message=str(exc), actor=actor)
            return PluginRunResult(module_id=self.module_id, success=False, error_message=str(exc))

    @staticmethod
    def ingest_vol_json(
        case_db_path: Path,
        json_text: str,
        plugin_name: str,
        evidence_id: str | None = None,
    ) -> int:
        data = json.loads(json_text)
        if not isinstance(data, list):
            return 0
        rows: list[dict[str, Any]] = []
        for item in data:
            proc_name = item.get("ImageFileName") or item.get("Process") or item.get("Owner") or plugin_name
            pid = item.get("PID") or item.get("Pid") or ""
            ts = item.get("CreateTime") or item.get("Created") or ""
            rows.append(
                {
                    "artifact_type": f"memory_{plugin_name.replace('.', '_')}",
                    "source_module": "volatility3",
                    "timestamp_utc": str(ts),
                    "name": f"{proc_name} (PID {pid})" if pid != "" else str(proc_name),
                    "summary": f"[{plugin_name}] {proc_name} {item.get('Args') or item.get('ForeignAddr') or ''}".strip(),
                    "severity": "high" if "malfind" in plugin_name else "info",
                    "raw": item,
                }
            )
        return insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id)


class BaseLeappPlugin(ForensicPlugin):
    report_category = "Dispositivos Móviles"
    report_priority = 2
    category = "mobile"
    version_args = ["--help"]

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
            return PluginRunResult(module_id=self.module_id, success=False, error_message=f"{self.name} no encontrado.")

        out_dir = output_dir / self.module_id
        out_dir.mkdir(parents=True, exist_ok=True)
        ev_type = "fs" if evidence_path.is_dir() else "zip"
        cmd = [str(exe), "-t", ev_type, "-i", str(evidence_path), "-o", str(out_dir)]
        run_id = start_module_run(case_db_path, self.module_id, evidence_id, " ".join(cmd))
        try:
            rc, _out, err, cmd_str = run_cli_command(cmd)
            if rc != 0:
                finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, cmd_str, err[:500], actor=actor)
                return PluginRunResult(module_id=self.module_id, success=False, command=cmd_str, error_message=err[:500])

            total = 0
            for csv_file in out_dir.rglob("*.csv"):
                rows = parse_csv_rows(
                    csv_file,
                    lambda r, src=csv_file.stem: {
                        "artifact_type": f"mobile_{src.lower()}",
                        "source_module": self.module_id,
                        "timestamp_utc": r.get("Timestamp") or r.get("Date") or "",
                        "name": src,
                        "summary": f"[{self.module_id}] {src}: {list(r.values())[:2]}",
                        "raw": dict(r),
                    },
                )
                total += insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id)

            finish_module_run(case_db_path, run_id, self.module_id, "completed", total, cmd_str, actor=actor)
            return PluginRunResult(module_id=self.module_id, success=True, command=cmd_str, records_ingested=total)
        except Exception as exc:
            finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, error_message=str(exc), actor=actor)
            return PluginRunResult(module_id=self.module_id, success=False, error_message=str(exc))


class AleappPlugin(BaseLeappPlugin):
    supported_host_os = ["windows", "linux", "macos"]
    supported_target_os = ["any"]
    module_id = "aleapp"
    name = "ALEAPP (Android Forensics)"
    description = "Ingesta y análisis de extracciones forenses de Android."
    executable_name = "aleapp.exe"
    download_url = ""
    github_repo = "abrignoni/ALEAPP"
    install_method = "github"
    asset_pattern = r"ALEAPP.*windows.*\.zip$"
    asset_patterns = {
        "windows": r"ALEAPP.*windows.*\.zip$",
        "linux": r"ALEAPP.*linux.*\.(AppImage|tar\.gz|zip|deb)$",
        "macos": r"ALEAPP.*(mac|darwin).*\.(dmg|zip)$",
        "any": r"ALEAPP.*windows.*\.zip$",
    }


class IleappPlugin(BaseLeappPlugin):
    supported_host_os = ["windows", "linux", "macos"]
    supported_target_os = ["any"]
    module_id = "ileapp"
    name = "iLEAPP (iOS Forensics)"
    description = "Ingesta y análisis de extracciones forenses de iOS."
    executable_name = "ileapp.exe"
    download_url = ""
    github_repo = "abrignoni/iLEAPP"
    install_method = "github"
    asset_pattern = r"iLEAPP.*windows.*\.zip$"
    asset_patterns = {
        "windows": r"iLEAPP.*windows.*\.zip$",
        "linux": r"iLEAPP.*linux.*\.(AppImage|tar\.gz|zip|deb)$",
        "macos": r"iLEAPP.*(mac|darwin).*\.(dmg|zip)$",
        "any": r"iLEAPP.*windows.*\.zip$",
    }

