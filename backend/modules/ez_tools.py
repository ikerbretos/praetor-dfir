"""Módulos de Eric Zimmerman (EZ Tools) con parámetros -f/-d corregidos y soporte skipped."""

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

EZ_BASE_URL = "https://download.ericzimmermanstools.com/net9"


def find_target_file(evidence_path: Path, filenames: tuple[str, ...]) -> Path | None:
    """Busca recursivamente el primer archivo que coincida (case-insensitive) en evidence_path."""
    if evidence_path.is_file():
        return evidence_path if evidence_path.name.lower() in filenames else None
    if not evidence_path.is_dir():
        return None
    low_set = {f.lower() for f in filenames}
    for item in evidence_path.rglob("*"):
        if item.is_file() and item.name.lower() in low_set:
            return item
    return None


class BaseEZToolPlugin(ForensicPlugin):
    """Clase base para herramientas CLI de Eric Zimmerman con salida CSV."""

    category = "ez_tools"
    download_url = ""
    install_method = "direct_url"
    asset_pattern = r"\.zip$"
    version_args = ["--help"]
    artifact_type: str = "ez_artifact"
    input_flag: str = "-f"
    supported_host_os = ["windows", "linux"]
    supported_target_os = ["windows"]
    install_hint_windows = "Instala automáticamente desde Módulos Forenses."
    install_hint_linux = "Instala .NET 6/9 (apt install dotnet-runtime-8.0) y usa Instalar desde Módulos Forenses."
    required_filenames: tuple[str, ...] = ()

    def resolve_target_input(self, evidence_path: Path) -> Path | None:
        if self.required_filenames:
            return find_target_file(evidence_path, self.required_filenames)
        return evidence_path

    def build_command(self, exe: Path, target_input: Path, out_dir: Path, **kwargs: Any) -> list[str]:
        flag = "-d" if target_input.is_dir() else self.input_flag
        return [str(exe), flag, str(target_input), "--csv", str(out_dir)]

    def map_row(self, row: dict[str, str]) -> dict[str, Any]:
        ts = (
            row.get("Created0x10")
            or row.get("DeletedOn")
            or row.get("SourceCreated")
            or row.get("LastRun")
            or row.get("TimeCreated")
            or row.get("Timestamp")
            or row.get("LastModified")
            or ""
        )
        path = (
            row.get("ParentPath")
            or row.get("LocalPath")
            or row.get("SourceFile")
            or row.get("FullPath")
            or row.get("ExeInfo")
            or row.get("Application")
            or ""
        )
        name = (
            row.get("FileName")
            or row.get("ExecutableName")
            or row.get("Name")
            or row.get("EventId")
            or self.module_id
        )
        return {
            "artifact_type": self.artifact_type,
            "source_module": self.module_id,
            "timestamp_utc": ts,
            "path": path,
            "name": name,
            "user": row.get("UserName") or row.get("User") or row.get("SecurityUserId") or "",
            "host": row.get("Computer") or row.get("MachineName") or "",
            "summary": f"{self.name}: {name} ({path})" if path else f"{self.name}: {name}",
            "raw": dict(row),
        }

    def ingest_csvs(self, case_db_path: Path, csv_dir: Path, evidence_id: str | None = None) -> tuple[int, list[str]]:
        total = 0
        files = list(csv_dir.rglob("*.csv"))
        for csv_file in files:
            rows = parse_csv_rows(csv_file, self.map_row)
            total += insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id)
        return total, [str(f) for f in files]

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
                success=True,
                skipped=True,
                skip_reason=f"{self.executable_name} no instalado en el sistema.",
            )

        target_input = self.resolve_target_input(evidence_path)
        if not target_input:
            reason = f"Artefacto requerido ({', '.join(self.required_filenames)}) no encontrado en la evidencia."
            run_id = start_module_run(case_db_path, self.module_id, evidence_id, "skipped")
            finish_module_run(case_db_path, run_id, self.module_id, "skipped", 0, error_message=reason, actor=actor)
            return PluginRunResult(module_id=self.module_id, success=True, skipped=True, skip_reason=reason)

        out_dir = output_dir / self.module_id
        out_dir.mkdir(parents=True, exist_ok=True)
        cmd = self.build_command(exe, target_input, out_dir, **kwargs)
        run_id = start_module_run(case_db_path, self.module_id, evidence_id, " ".join(cmd))
        try:
            rc, out, err, cmd_str = run_cli_command(cmd)
            msg = (err or out or f"Exit code {rc}")[:500]
            if rc != 0:
                finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, cmd_str, msg, actor=actor)
                return PluginRunResult(module_id=self.module_id, success=False, command=cmd_str, error_message=msg)

            total, files = self.ingest_csvs(case_db_path, out_dir, evidence_id=evidence_id)
            finish_module_run(case_db_path, run_id, self.module_id, "completed", total, cmd_str, actor=actor)
            return PluginRunResult(
                module_id=self.module_id,
                success=True,
                command=cmd_str,
                records_ingested=total,
                output_files=files,
            )
        except Exception as exc:
            finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, error_message=str(exc), actor=actor)
            return PluginRunResult(module_id=self.module_id, success=False, error_message=str(exc))


class MFTECmdPlugin(BaseEZToolPlugin):
    module_id = "mftecmd"
    name = "MFTECmd ($MFT/$UsnJrnl)"
    description = "Parser de $MFT, $UsnJrnl y $LogFile de NTFS."
    executable_name = "MFTECmd.exe"
    github_repo = "EricZimmerman/MFTECmd"
    direct_url = f"{EZ_BASE_URL}/MFTECmd.zip"
    artifact_type = "filesystem_mft"
    report_category = "Sistema de Archivos"
    report_priority = 3
    is_raw_filesystem = True
    required_filenames = ("$mft",)
    input_flag = "-f"


class RBCmdPlugin(BaseEZToolPlugin):
    module_id = "rbcmd"
    name = "RBCmd (Papelera de Reciclaje)"
    description = "Parser de archivos $I/$R de la Papelera de Windows."
    executable_name = "RBCmd.exe"
    github_repo = "EricZimmerman/RBCmd"
    direct_url = f"{EZ_BASE_URL}/RBCmd.zip"
    artifact_type = "recycle_bin"
    report_category = "Archivos Eliminados"
    report_priority = 2


class LECmdPlugin(BaseEZToolPlugin):
    module_id = "lecmd"
    name = "LECmd (Accesos Directos .lnk)"
    description = "Parser de archivos LNK para rastrear apertura y copia de archivos."
    executable_name = "LECmd.exe"
    github_repo = "EricZimmerman/LECmd"
    direct_url = f"{EZ_BASE_URL}/LECmd.zip"
    artifact_type = "lnk_file"
    report_category = "Documentos y Accesos de Usuario"
    report_priority = 2


class JLECmdPlugin(BaseEZToolPlugin):
    module_id = "jlecmd"
    name = "JLECmd (Jump Lists)"
    description = "Parser de Jump Lists de Windows."
    executable_name = "JLECmd.exe"
    github_repo = "EricZimmerman/JLECmd"
    direct_url = f"{EZ_BASE_URL}/JLECmd.zip"
    artifact_type = "jump_list"
    report_category = "Documentos y Accesos de Usuario"
    report_priority = 2


class SBECmdPlugin(BaseEZToolPlugin):
    module_id = "sbecmd"
    name = "SBECmd (Shellbags)"
    description = "Parser de Shellbags del Registro de Windows."
    executable_name = "SBECmd.exe"
    github_repo = "EricZimmerman/SBECmd"
    direct_url = f"{EZ_BASE_URL}/SBECmd.zip"
    artifact_type = "shellbag"
    report_category = "Documentos y Accesos de Usuario"
    report_priority = 2
    input_flag = "-d"


class RECmdPlugin(BaseEZToolPlugin):
    module_id = "recmd"
    name = "RECmd (Registro de Windows)"
    description = "Parser de colmenas del Registro (USBSTOR, MountPoints2, UserAssist, BAM/DAM)."
    executable_name = "RECmd.exe"
    github_repo = "EricZimmerman/RECmd"
    direct_url = f"{EZ_BASE_URL}/RECmd.zip"
    artifact_type = "registry"
    report_category = "Dispositivos USB y Registro"
    report_priority = 2

    def build_command(self, exe: Path, target_input: Path, out_dir: Path, **kwargs: Any) -> list[str]:
        cmd = super().build_command(exe, target_input, out_dir, **kwargs)
        batch_dir = exe.parent / "BatchExamples"
        if batch_dir.is_dir():
            rebs = list(batch_dir.glob("*Kroll*.reb")) or list(batch_dir.glob("*.reb"))
            if rebs:
                cmd.extend(["--bn", str(rebs[0])])
        return cmd


class WxTCmdPlugin(BaseEZToolPlugin):
    module_id = "wxtcmd"
    name = "WxTCmd (Windows Timeline)"
    description = "Parser de ActivitiesCache.db (Windows Timeline)."
    executable_name = "WxTCmd.exe"
    github_repo = "EricZimmerman/WxTCmd"
    direct_url = f"{EZ_BASE_URL}/WxTCmd.zip"
    artifact_type = "windows_timeline"
    report_category = "Actividad de Usuario"
    report_priority = 2
    required_filenames = ("activitiescache.db",)
    input_flag = "-f"


class PECmdPlugin(BaseEZToolPlugin):
    module_id = "pecmd"
    name = "PECmd (Prefetch)"
    description = "Parser de archivos Prefetch (.pf) de ejecución de programas."
    executable_name = "PECmd.exe"
    github_repo = "EricZimmerman/PECmd"
    direct_url = f"{EZ_BASE_URL}/PECmd.zip"
    artifact_type = "prefetch"
    report_category = "Ejecución de Programas"
    report_priority = 2


class AmcacheParserPlugin(BaseEZToolPlugin):
    module_id = "amcacheparser"
    name = "AmcacheParser"
    description = "Parser de Amcache.hve para evidencia de ejecución y SHA1."
    executable_name = "AmcacheParser.exe"
    github_repo = "EricZimmerman/AmcacheParser"
    direct_url = f"{EZ_BASE_URL}/AmcacheParser.zip"
    artifact_type = "amcache"
    report_category = "Ejecución de Programas"
    report_priority = 2
    required_filenames = ("amcache.hve",)
    input_flag = "-f"


class AppCompatCacheParserPlugin(BaseEZToolPlugin):
    module_id = "appcompatcache"
    name = "AppCompatCacheParser (ShimCache)"
    description = "Parser de ShimCache del Registro SYSTEM."
    executable_name = "AppCompatCacheParser.exe"
    github_repo = "EricZimmerman/AppCompatCacheParser"
    direct_url = f"{EZ_BASE_URL}/AppCompatCacheParser.zip"
    artifact_type = "shimcache"
    report_category = "Ejecución de Programas"
    report_priority = 2
    required_filenames = ("system",)
    input_flag = "-f"


class SrumECmdPlugin(BaseEZToolPlugin):
    module_id = "srumecmd"
    name = "SrumECmd (SRUM)"
    description = "Parser de SRUDB.dat para uso de aplicaciones y volumen de red (exfiltración)."
    executable_name = "SrumECmd.exe"
    github_repo = "EricZimmerman/SrumECmd"
    direct_url = f"{EZ_BASE_URL}/SrumECmd.zip"
    artifact_type = "srum_network"
    report_category = "Red y Exfiltración (SRUM)"
    report_priority = 2
    required_filenames = ("srudb.dat",)
    input_flag = "-f"


class EvtxECmdPlugin(BaseEZToolPlugin):
    module_id = "evtxecmd"
    name = "EvtxECmd (Event Logs)"
    description = "Parser estructurado de logs de eventos .evtx."
    executable_name = "EvtxECmd.exe"
    github_repo = "EricZimmerman/evtx"
    direct_url = f"{EZ_BASE_URL}/EvtxECmd.zip"
    artifact_type = "event_log"
    report_category = "Logs de Eventos"
    report_priority = 2
