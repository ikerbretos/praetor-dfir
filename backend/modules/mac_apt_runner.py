"""Módulo oficial de análisis forense macOS basado en ydkhatri/mac_apt."""

import csv
from datetime import datetime, timezone
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
from typing import Any

from backend.core.database import get_case_db
from backend.core.taxonomy import classify_artifact
from backend.modules.base import ForensicPlugin, PluginRunResult, PluginStatus
from backend.modules.common import finish_module_run, insert_artifacts_batch, start_module_run

DEFAULT_MAC_APT_PATH = Path(__file__).resolve().parents[2] / "tools" / "mac_apt" / "mac_apt.py"

STABLE_MAC_APT_PLUGINS = [
    "BASICINFO",
    "USERS",
    "SAFARI",
    "CHROMIUM",
    "FIREFOX",
    "RECENTITEMS",
    "QUARANTINE",
    "TRASH",
    "AUTOSTART",
    "DOCKITEMS",
    "SPOTLIGHT",
    "FSEVENTS",
    "IMESSAGE",
    "NOTES",
    "WIFI",
    "BLUETOOTH",
    "TERMINALSTATE",
]

TS_COLUMN_HINTS = (
    "date",
    "time",
    "timestamp",
    "visited",
    "created",
    "modified",
    "deleted",
    "last_used",
    "lastused",
    "added",
    "mtime",
    "ctime",
)


def _normalize_utc_ts(val: Any) -> str | None:
    if val is None:
        return None
    s = str(val).strip()
    if not s or s.lower() in ("none", "null", "n/a", "n/d", "0", "0.0"):
        return None
    if s == "2026-01-01T00:00:00Z":
        return None

    # ISO-like: 2012-07-16 14:22:01 or 2012-07-16T14:22:01+00:00
    m = re.match(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$", s)
    if m:
        return f"{m.group(1)}T{m.group(2)}Z"

    # Date only: 2012-07-16
    if re.match(r"^\d{4}-\d{2}-\d{2}$", s):
        return f"{s}T00:00:00Z"

    # Unix epoch (seconds)
    if re.match(r"^\d{9,10}(?:\.\d+)?$", s):
        try:
            num = float(s)
            if 946684800 <= num <= 2524608000:
                return datetime.fromtimestamp(num, tz=timezone.utc).isoformat()
        except Exception:
            pass
    return None


CANONICAL_TO_ATYPE = {
    "Archivos Eliminados": "recycle_bin",
    "Dispositivos USB y Almacenamiento": "usb_device",
    "Navegación Web y Descargas": "browser_history",
    "Correo y Comunicaciones": "email_message",
    "Ejecución, Comandos y Persistencia": "program_execution",
    "Documentos y Actividad de Usuario": "user_document",
    "Logs, Red y Seguridad": "event_log",
    "Información del Sistema y Cuentas": "system_info",
    "Memoria RAM y Móviles": "mobile_backup",
}


def _map_mac_apt_category(table_name: str, context: str = "") -> tuple[str, str]:
    cat = classify_artifact("mac_apt", "", target_os="macos", raw_source=f"[{table_name}] {context}")
    return cat, CANONICAL_TO_ATYPE.get(cat, "macos_artifact")


def _row_to_artifact(table_name: str, row_dict: dict[str, Any]) -> dict[str, Any] | None:
    row_dict = {
        k: (f"<bytes:{len(v)}>" if isinstance(v, (bytes, bytearray)) else v)
        for k, v in row_dict.items()
    }
    report_cat, art_type = _map_mac_apt_category(table_name)

    # Extraer fecha UTC real si existe
    ts_utc: str | None = None
    for k, v in row_dict.items():
        kl = k.lower()
        if any(h in kl for h in TS_COLUMN_HINTS):
            ts_utc = _normalize_utc_ts(v)
            if ts_utc:
                break

    # Extraer ruta completa del artefacto
    full_path = ""
    for pk in ("Source", "Source_Path", "FilePath", "Path", "Full_Path", "Original_Path", "URL", "Url", "ItemPath", "AppPath", "Plist_Path"):
        for rk, rv in row_dict.items():
            if rk.lower() == pk.lower() and rv and str(rv).strip():
                full_path = str(rv).strip()
                break
        if full_path:
            break

    name_val = ""
    for nk in ("Name", "ItemName", "Title", "UserName", "Username", "AppName", "Command", "SSID", "Key"):
        for rk, rv in row_dict.items():
            if rk.lower() == nk.lower() and rv and str(rv).strip():
                name_val = str(rv).strip()
                break
        if name_val:
            break

    if not full_path:
        full_path = name_val or table_name
    if not name_val:
        name_val = Path(full_path).name if ("/" in full_path or "\\" in full_path) else full_path[:120]

    # Construir resumen legible sin relleno vacío
    non_empty = [f"{k}: {v}" for k, v in row_dict.items() if v is not None and str(v).strip() not in ("", "None")][:4]
    if not non_empty:
        return None
    summary = f"[{table_name}] " + " | ".join(non_empty)

    user_val = ""
    for uk in ("User", "UserName", "Username", "Account"):
        for rk, rv in row_dict.items():
            if rk.lower() == uk.lower() and rv:
                user_val = str(rv).strip()
                break
        if user_val:
            break

    return {
        "artifact_type": art_type,
        "source_module": "mac_apt",
        "timestamp_utc": ts_utc,
        "path": full_path,
        "name": name_val[:180],
        "user": user_val,
        "summary": summary[:300],
        "raw": {**row_dict, "mac_apt_table": table_name, "report_category": report_cat},
    }


class MacAptPlugin(ForensicPlugin):
    module_id = "mac_apt"
    name = "mac_apt (Suite Integral macOS)"
    category = "macos"
    description = "Motor oficial macOS (ydkhatri/mac_apt) para HFS+/APFS (.E01, .dd, .dmg o montado): Safari, Trash, Spotlight, FSEvents, Usuarios, Autostart y Red."
    executable_name = "mac_apt.py"
    download_url = "https://github.com/ydkhatri/mac_apt"
    report_category = "Artefactos macOS"
    report_priority = 2
    supported_host_os = ["windows", "linux"]
    supported_target_os = ["macos"]
    install_hint_windows = "Colocar en tools/mac_apt/ e instalar dependencias en Python"
    install_hint_linux = "git clone https://github.com/ydkhatri/mac_apt tools/mac_apt && pip install -r tools/mac_apt/requirements.txt"

    def _resolve_script(self, custom_path: str | None = None) -> Path | None:
        if custom_path:
            p = Path(custom_path)
            if p.is_file():
                return p
            if p.is_dir() and (p / "mac_apt.py").is_file():
                return p / "mac_apt.py"
        if DEFAULT_MAC_APT_PATH.is_file():
            return DEFAULT_MAC_APT_PATH
        return None

    def check_availability(self, custom_path: str | None = None) -> PluginStatus:
        script = self._resolve_script(custom_path)
        ok = script is not None
        return PluginStatus(
            module_id=self.module_id,
            name=self.name,
            category=self.category,
            description=self.description,
            executable_name=self.executable_name,
            download_url=self.download_url,
            is_available=ok,
            resolved_path=str(script) if script else "",
            version="mac_apt instalado" if ok else "",
            supported_host_os=list(self.supported_host_os),
            supported_target_os=list(self.supported_target_os),
            install_hint_windows=self.install_hint_windows,
            install_hint_linux=self.install_hint_linux,
        )

    def run(
        self,
        case_db_path: Path,
        evidence_path: Path,
        output_dir: Path,
        actor: str = "system",
        custom_path: str | None = None,
        **kwargs: Any,
    ) -> PluginRunResult:
        evidence_id = kwargs.get("evidence_id")
        script = self._resolve_script(custom_path)
        if script is None:
            return PluginRunResult(
                module_id=self.module_id,
                success=False,
                error_message="No se encontró tools/mac_apt/mac_apt.py.",
            )

        if evidence_path.is_dir():
            input_type = "MOUNTED"
        elif evidence_path.is_file():
            ext = evidence_path.suffix.lower()
            if ext in (".e01", ".ex01"):
                input_type = "E01"
            elif ext == ".dmg":
                input_type = "DMG"
            else:
                input_type = "DD"
        else:
            return PluginRunResult(
                module_id=self.module_id,
                success=False,
                error_message=f"Ruta de evidencia no encontrada: {evidence_path}",
            )

        mac_out = output_dir / "mac_apt" / (evidence_id or evidence_path.stem)
        if mac_out.exists():
            shutil.rmtree(mac_out, ignore_errors=True)
        mac_out.mkdir(parents=True, exist_ok=True)

        cmd = [
            sys.executable,
            str(script),
            "-c",
            "-o",
            str(mac_out),
            input_type,
            str(evidence_path),
            *STABLE_MAC_APT_PLUGINS,
        ]
        cmd_str = " ".join(f'"{c}"' if " " in c else c for c in cmd)
        run_id = start_module_run(case_db_path, self.module_id, evidence_id, cmd_str)

        with get_case_db(case_db_path) as conn:
            conn.execute(
                "DELETE FROM timeline_events WHERE source = ? AND COALESCE(evidence_id, '') = ?",
                (self.module_id, evidence_id or ""),
            )
            conn.execute(
                "DELETE FROM artifacts WHERE source_module = ? AND COALESCE(evidence_id, '') = ?",
                (self.module_id, evidence_id or ""),
            )

        try:
            proc = subprocess.run(
                cmd,
                cwd=str(script.parent),
                capture_output=True,
                text=True,
                timeout=600,
                check=False,
            )
            db_file = next(mac_out.rglob("mac_apt.db"), None)
            if db_file is None:
                # Reintento con lista estable de plugins individuales si FAST falló
                cmd_fallback = [
                    sys.executable,
                    str(script),
                    "-c",
                    "-o",
                    str(mac_out),
                    input_type,
                    str(evidence_path),
                    *STABLE_MAC_APT_PLUGINS,
                ]
                cmd_str = " ".join(f'"{c}"' if " " in c else c for c in cmd_fallback)
                proc = subprocess.run(
                    cmd_fallback,
                    cwd=str(script.parent),
                    capture_output=True,
                    text=True,
                    timeout=600,
                    check=False,
                )
                db_file = next(mac_out.rglob("mac_apt.db"), None)

            rows: list[dict[str, Any]] = []
            seen: set[tuple[str, str, str | None]] = set()
            tables_read: list[str] = []

            if db_file and db_file.is_file():
                conn = sqlite3.connect(f"file:{db_file}?mode=ro", uri=True)
                conn.row_factory = sqlite3.Row
                try:
                    tbls = [
                        r[0]
                        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                        if not r[0].startswith("sqlite_") and r[0].lower() not in ("plugin_info", "version", "mac_apt_info")
                    ]
                    for tbl in tbls:
                        try:
                            tbl_rows = conn.execute(f'SELECT * FROM "{tbl}" LIMIT 5000').fetchall()
                        except sqlite3.Error:
                            continue
                        if tbl_rows:
                            tables_read.append(tbl)
                        for tr in tbl_rows:
                            art = _row_to_artifact(tbl, dict(tr))
                            if art is None:
                                continue
                            dkey = (art["path"].lower(), art["summary"].lower(), art["timestamp_utc"])
                            if dkey in seen:
                                continue
                            seen.add(dkey)
                            rows.append(art)
                finally:
                    conn.close()

            if not rows:
                for csv_file in mac_out.rglob("*.csv"):
                    tbl = csv_file.stem
                    try:
                        with csv_file.open("r", encoding="utf-8-sig", errors="replace", newline="") as f:
                            for cr in csv.DictReader(f):
                                art = _row_to_artifact(tbl, dict(cr))
                                if art is None:
                                    continue
                                dkey = (art["path"].lower(), art["summary"].lower(), art["timestamp_utc"])
                                if dkey in seen:
                                    continue
                                seen.add(dkey)
                                rows.append(art)
                        tables_read.append(tbl)
                    except Exception:
                        continue

            if proc.returncode != 0 and not rows:
                err_tail = (proc.stderr or proc.stdout or f"exit {proc.returncode}")[-500:]
                finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, cmd_str, error_message=err_tail, actor=actor)
                return PluginRunResult(module_id=self.module_id, success=False, command=cmd_str, error_message=err_tail)

            count = insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id)
            details = f"mac_apt ({input_type}) | tablas={','.join(tables_read[:15])} | registros={count}"
            finish_module_run(case_db_path, run_id, self.module_id, "completed", count, cmd_str, actor=actor)
            return PluginRunResult(
                module_id=self.module_id,
                success=True,
                command=cmd_str,
                records_ingested=count,
                output_files=[str(db_file)] if db_file else [],
            )
        except Exception as exc:
            finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, cmd_str, error_message=str(exc), actor=actor)
            return PluginRunResult(module_id=self.module_id, success=False, command=cmd_str, error_message=str(exc))
