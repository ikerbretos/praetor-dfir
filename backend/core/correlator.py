"""Motor de Correlación Automática de Incidentes DFIR (backend/core/correlator.py)."""

import json
from pathlib import Path
from typing import Any

from backend.core.audit import log_audit_event, utc_now_iso
from backend.core.database import get_case_db


CLOUD_DOMAINS = ("wetransfer.com", "mega.nz", "drive.google.com", "dropbox.com", "onedrive.live.com")
USB_SQL_WHERE = """(
    UPPER(path) LIKE '%USBSTOR%' OR UPPER(path) LIKE '%MOUNTPOINTS2%'
    OR UPPER(summary) LIKE '%USB%' OR UPPER(path) LIKE '%REMOVABLE%'
    OR LOWER(artifact_type) = 'usb_device'
)"""
SUSPICIOUS_EXTS = (".exe", ".ps1", ".bat", ".vbs", ".scr", ".hta")
WIPER_TOOLS = ("ccleaner", "bleachbit", "sdelete", "eraser", "cipher")


class IncidentCorrelator:
    """Cruza artefactos normalizados del caso para generar alertas automáticas."""

    def __init__(self, case_db_path: Path) -> None:
        self.case_db_path = case_db_path

    def run_all(self, actor: str = "correlator") -> list[dict[str, Any]]:
        """Ejecuta todas las reglas de correlación y persiste las alertas nuevas."""
        generated: list[dict[str, Any]] = []
        with get_case_db(self.case_db_path) as conn:
            generated.extend(self._rule_usb_exfiltration(conn))
            generated.extend(self._rule_anti_forensics(conn))
            generated.extend(self._rule_suspicious_web_downloads(conn))
            generated.extend(self._rule_elevate_sigma_yara(conn))

            conn.execute("DELETE FROM alerts WHERE rule_name LIKE 'CORR_%'")
            if generated:
                conn.executemany(
                    """
                    INSERT INTO alerts (
                        evidence_id, severity, rule_name, category, title, description, timestamp_utc, raw_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            a.get("evidence_id"),
                            a["severity"],
                            a["rule_name"],
                            a["category"],
                            a["title"],
                            a["description"],
                            a["timestamp_utc"],
                            json.dumps(a.get("raw", {}), ensure_ascii=False),
                        )
                        for a in generated
                    ],
                )

        log_audit_event(
            case_db_path=self.case_db_path,
            actor=actor,
            action="correlation_executed",
            module="correlator",
            details={"alerts_generated": len(generated)},
        )
        return generated

    def _rule_usb_exfiltration(self, conn: Any) -> list[dict[str, Any]]:
        usb_rows = conn.execute(
            f"SELECT id, timestamp_utc, name, path, summary FROM artifacts WHERE {USB_SQL_WHERE}"
        ).fetchall()

        lnk_sbe_rows = conn.execute(
            """
            SELECT id, timestamp_utc, name, path FROM artifacts
            WHERE artifact_type IN ('lnk_file', 'shellbag', 'srum_network')
            """
        ).fetchall()

        if usb_rows and lnk_sbe_rows:
            return [
                {
                    "severity": "critical",
                    "rule_name": "CORR_USB_EXFILTRATION",
                    "category": "exfiltration",
                    "title": "Posible exfiltración / copia de archivos a dispositivo USB",
                    "description": (
                        f"Se detectaron {len(usb_rows)} eventos de conexión USB correlacionados con "
                        f"{len(lnk_sbe_rows)} artefactos de acceso/red (.lnk, Shellbags, SRUM)."
                    ),
                    "timestamp_utc": usb_rows[0]["timestamp_utc"] or utc_now_iso(),
                    "raw": {
                        "usb_events": [dict(r) for r in usb_rows[:5]],
                        "access_events": [dict(r) for r in lnk_sbe_rows[:5]],
                    },
                }
            ]
        return []

    def _rule_anti_forensics(self, conn: Any) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        del_rows = conn.execute(
            "SELECT id, timestamp_utc, name, path, summary FROM artifacts WHERE artifact_type IN ('recycle_bin', 'filesystem_mft')"
        ).fetchall()

        wiper_rows = conn.execute(
            "SELECT id, timestamp_utc, name, path, summary FROM artifacts WHERE artifact_type IN ('prefetch', 'amcache', 'shimcache', 'event_log')"
        ).fetchall()

        matched_wipers = [
            dict(r)
            for r in wiper_rows
            if any(w in (r["name"] + " " + r["path"] + " " + r["summary"]).lower() for w in WIPER_TOOLS)
        ]
        log_clear = [
            dict(r)
            for r in wiper_rows
            if "1102" in (r["name"] + " " + r["summary"]) or "104" in (r["name"] + " " + r["summary"])
        ]

        if matched_wipers or log_clear or len(del_rows) >= 1:
            if matched_wipers or log_clear:
                alerts.append(
                    {
                        "severity": "critical",
                        "rule_name": "CORR_ANTI_FORENSICS",
                        "category": "anti_forensics",
                        "title": "Actividad antiforense / borrado deliberado detectado",
                        "description": (
                            f"Detectadas herramientas de limpieza ({len(matched_wipers)}), "
                            f"borrado de logs 1102/104 ({len(log_clear)}) y {len(del_rows)} borrados."
                        ),
                        "timestamp_utc": (matched_wipers or log_clear)[0]["timestamp_utc"] or utc_now_iso(),
                        "raw": {"wipers": matched_wipers[:5], "log_clear": log_clear[:5]},
                    }
                )
        return alerts

    def _rule_suspicious_web_downloads(self, conn: Any) -> list[dict[str, Any]]:
        rows = conn.execute(
            "SELECT id, timestamp_utc, name, path, summary FROM artifacts WHERE artifact_type LIKE 'browser%'"
        ).fetchall()

        suspicious: list[dict[str, Any]] = []
        for r in rows:
            blob = f"{r['path']} {r['name']} {r['summary']}".lower()
            if any(dom in blob for dom in CLOUD_DOMAINS) or any(blob.endswith(ext) or ext in blob for ext in SUSPICIOUS_EXTS):
                suspicious.append(dict(r))

        if suspicious:
            return [
                {
                    "severity": "high",
                    "rule_name": "CORR_SUSPICIOUS_WEB_CLOUD",
                    "category": "web_activity",
                    "title": "Acceso a nube personal o descarga sospechosa detectada",
                    "description": f"Se identificaron {len(suspicious)} eventos web hacia servicios cloud o ejecutables/scripts.",
                    "timestamp_utc": suspicious[0]["timestamp_utc"] or utc_now_iso(),
                    "raw": {"matches": suspicious[:10]},
                }
            ]
        return []

    def _rule_elevate_sigma_yara(self, conn: Any) -> list[dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT id, timestamp_utc, name, path, summary, severity, artifact_type
            FROM artifacts
            WHERE artifact_type IN ('sigma_detection', 'yara_match')
              AND severity IN ('critical', 'high')
            """
        ).fetchall()

        existing_titles = {
            r["title"] for r in conn.execute("SELECT title FROM alerts WHERE category IN ('sigma', 'yara')").fetchall()
        }
        alerts: list[dict[str, Any]] = []
        for r in rows:
            title = f"Elevación {r['artifact_type']}: {r['name']}"
            if title not in existing_titles:
                alerts.append(
                    {
                        "severity": r["severity"],
                        "rule_name": f"ELEV_{r['artifact_type'].upper()}",
                        "category": "sigma" if "sigma" in r["artifact_type"] else "yara",
                        "title": title,
                        "description": r["summary"] or title,
                        "timestamp_utc": r["timestamp_utc"] or utc_now_iso(),
                        "raw": dict(r),
                    }
                )
        return alerts

