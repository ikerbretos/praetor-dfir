"""Sistema de registro de auditoría forense (audit_log) conforme a rigor pericial."""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.core.database import get_case_db


def utc_now_iso() -> str:
    """Devuelve la marca temporal actual en UTC formato ISO-8601."""
    return datetime.now(timezone.utc).isoformat()


def log_audit_event(
    case_db_path: Path,
    actor: str,
    action: str,
    module: str = "system",
    command: str = "",
    details: dict[str, Any] | None = None,
    status: str = "ok",
) -> int:
    """Registra una entrada inmutable en la tabla audit_log del caso."""
    timestamp = utc_now_iso()
    details_str = json.dumps(details or {}, ensure_ascii=False)
    with get_case_db(case_db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO audit_log (timestamp_utc, actor, action, module, command, details_json, status)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (timestamp, actor, action, module, command, details_str, status),
        )
        return int(cursor.lastrowid)


def get_audit_logs(
    case_db_path: Path,
    limit: int = 100,
    offset: int = 0,
    module: str | None = None,
) -> list[dict[str, Any]]:
    """Consulta el registro de auditoría del caso."""
    query = "SELECT * FROM audit_log"
    params: list[Any] = []
    if module:
        query += " WHERE module = ?"
        params.append(module)
    query += " ORDER BY id DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    with get_case_db(case_db_path) as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]
