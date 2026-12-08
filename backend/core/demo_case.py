"""Generador del Caso Demo realista: CASO-2026-114 - Fuga de Información Corporativa."""

import hashlib
from pathlib import Path
from typing import Any

from backend.core.audit import log_audit_event
from backend.core.case_manager import CaseManager
from backend.core.correlator import IncidentCorrelator
from backend.core.database import get_case_db
from backend.modules.common import insert_alerts_batch, insert_artifacts_batch


def create_demo_case(case_manager: CaseManager) -> dict[str, Any]:
    """Crea y puebla el caso demo completo con evidencias, artefactos, alertas y auditoría."""
    case = case_manager.create_case(
        case_number="CASO-2026-114",
        title="Fuga de Información Corporativa",
        examiner="Dra. Elena Vance (Perito Judicial)",
        requester="Juzgado de Instrucción nº 4 de Madrid",
        description=(
            "Investigación pericial por presunta exfiltración de base de datos de clientes "
            "(Clientes_2026) mediante dispositivo USB externo y servicios de nube personal."
        ),
    )
    case_id = case["case_id"]
    db_path = Path(case["db_path"])

    # Registrar evidencia con hashes reales calculados sobre un bloque determinista
    sample_bytes = b"PRAETOR_DFIR_DEMO_IMAGE_E01_CORPORATE_WORKSTATION_2026"
    md5_h = hashlib.md5(sample_bytes).hexdigest()
    sha256_h = hashlib.sha256(sample_bytes).hexdigest()
    sha512_h = hashlib.sha512(sample_bytes).hexdigest()

    with get_case_db(db_path) as conn:
        conn.execute(
            """
            INSERT INTO evidences (
                evidence_id, name, source_path, evidence_type,
                size_bytes, md5, sha256, sha512, integrity_status, acquired_at_utc, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'verified', '2026-12-01T08:30:00Z', ?)
            """,
            (
                "ev-demo-01",
                "PC-FINANZAS-04.E01",
                "D:\\Evidencias\\CASO-2026-114\\PC-FINANZAS-04.E01",
                "E01",
                53687091200,
                md5_h,
                sha256_h,
                sha512_h,
                "Imagen forense adquirida con bloqueador de escritura físico.",
            ),
        )

    artifacts = [
        {
            "artifact_type": "registry",
            "source_module": "recmd",
            "timestamp_utc": "2026-12-01T09:12:10Z",
            "path": "SYSTEM\\CurrentControlSet\\Enum\\USBSTOR\\Disk&Ven_Kingston&Prod_DataTraveler_3.0",
            "name": "Kingston DataTraveler 3.0",
            "user": "m.garcia",
            "host": "PC-FINANZAS-04",
            "summary": "Conexión de dispositivo USB Kingston DataTraveler (S/N: 001A7DDA7113)",
            "raw": {"vendor": "Kingston", "product": "DataTraveler 3.0", "drive_letter": "E:"},
        },
        {
            "artifact_type": "lnk_file",
            "source_module": "lecmd",
            "timestamp_utc": "2026-12-01T09:14:05Z",
            "path": "E:\\Clientes_2026\\Listado_Clientes_VIP_2026.xlsx",
            "name": "Listado_Clientes_VIP_2026.lnk",
            "user": "m.garcia",
            "host": "PC-FINANZAS-04",
            "summary": "Acceso directo .lnk apuntando a E:\\Clientes_2026\\Listado_Clientes_VIP_2026.xlsx",
            "raw": {"target": "E:\\Clientes_2026\\Listado_Clientes_VIP_2026.xlsx", "volume": "KINGSTON"},
        },
        {
            "artifact_type": "shellbag",
            "source_module": "sbecmd",
            "timestamp_utc": "2026-12-01T09:14:30Z",
            "path": "E:\\Clientes_2026",
            "name": "Clientes_2026",
            "user": "m.garcia",
            "host": "PC-FINANZAS-04",
            "summary": "Exploración de carpeta Clientes_2026 en unidad extraíble E:",
            "raw": {"shellbag_path": "E:\\Clientes_2026"},
        },
        {
            "artifact_type": "srum_network",
            "source_module": "srumecmd",
            "timestamp_utc": "2026-12-01T09:18:00Z",
            "path": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
            "name": "chrome.exe (SRUM)",
            "user": "m.garcia",
            "host": "PC-FINANZAS-04",
            "summary": "Tráfico saliente elevado en chrome.exe: 482 MB enviados",
            "raw": {"bytes_sent": 505413632, "bytes_recvd": 12450120},
        },
        {
            "artifact_type": "browser_history",
            "source_module": "hindsight",
            "timestamp_utc": "2026-12-01T09:19:22Z",
            "path": "https://wetransfer.com/upload/clientes_2026_backup",
            "name": "WeTransfer - Send Large Files",
            "user": "m.garcia",
            "host": "PC-FINANZAS-04",
            "summary": "Subida de archivo comprimido a WeTransfer",
            "raw": {"url": "https://wetransfer.com/upload/clientes_2026_backup", "browser": "Chrome"},
        },
        {
            "artifact_type": "browser_history",
            "source_module": "hindsight",
            "timestamp_utc": "2026-12-01T09:22:10Z",
            "path": "https://mega.nz/fm/9928172",
            "name": "MEGA Cloud Storage",
            "user": "m.garcia",
            "host": "PC-FINANZAS-04",
            "summary": "Acceso a nube personal MEGA tras copia USB",
            "raw": {"url": "https://mega.nz/fm/9928172", "browser": "Chrome"},
        },
        {
            "artifact_type": "recycle_bin",
            "source_module": "rbcmd",
            "timestamp_utc": "2026-12-01T09:25:40Z",
            "path": "C:\\Users\\m.garcia\\Desktop\\Clientes_2026.zip",
            "name": "$I9A2B1C.zip",
            "user": "m.garcia",
            "host": "PC-FINANZAS-04",
            "summary": "Archivo Clientes_2026.zip enviado a la Papelera de Reciclaje",
            "raw": {"original_path": "C:\\Users\\m.garcia\\Desktop\\Clientes_2026.zip", "size_bytes": 498123456},
        },
        {
            "artifact_type": "prefetch",
            "source_module": "pecmd",
            "timestamp_utc": "2026-12-01T09:28:15Z",
            "path": "C:\\Program Files\\CCleaner\\CCleaner64.exe",
            "name": "CCLEANER64.EXE",
            "user": "m.garcia",
            "host": "PC-FINANZAS-04",
            "summary": "Ejecución de herramienta de limpieza CCleaner64.exe",
            "raw": {"run_count": 1, "last_run": "2026-12-01T09:28:15Z"},
        },
        {
            "artifact_type": "sigma_detection",
            "source_module": "hayabusa",
            "timestamp_utc": "2026-12-01T09:30:02Z",
            "path": "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
            "name": "Security Event Log Cleared (Event ID 1102)",
            "user": "m.garcia",
            "host": "PC-FINANZAS-04",
            "summary": "[CRITICAL] Borrado del registro de auditoría de Seguridad (Event ID 1102)",
            "severity": "critical",
            "raw": {"event_id": 1102, "channel": "Security"},
        },
        {
            "artifact_type": "memory_windows_pslist",
            "source_module": "volatility3",
            "timestamp_utc": "2026-12-01T09:31:00Z",
            "path": "C:\\Program Files\\CCleaner\\CCleaner64.exe",
            "name": "CCleaner64.exe (PID 6120)",
            "user": "m.garcia",
            "host": "PC-FINANZAS-04",
            "summary": "[windows.pslist] Proceso activo CCleaner64.exe en volcado de RAM",
            "raw": {"PID": 6120, "PPID": 4100},
        },
    ]

    insert_artifacts_batch(db_path, artifacts, evidence_id="ev-demo-01")
    insert_alerts_batch(
        db_path,
        [
            {
                "severity": "critical",
                "rule_name": "SIGMA_WIN_SECURITY_LOG_CLEARED",
                "category": "sigma",
                "title": "Borrado de Registro de Eventos de Seguridad (Event ID 1102)",
                "description": "El usuario m.garcia ejecutó el borrado del log Security.evtx a las 09:30:02 UTC.",
                "timestamp_utc": "2026-12-01T09:30:02Z",
            }
        ],
        evidence_id="ev-demo-01",
    )

    IncidentCorrelator(db_path).run_all(actor="demo_loader")
    log_audit_event(
        case_db_path=db_path,
        actor="Dra. Elena Vance",
        action="demo_case_loaded",
        module="demo",
        details={"case_id": case_id, "artifacts": len(artifacts)},
    )
    return case
