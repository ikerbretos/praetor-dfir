"""Sistema de registro de auditoría forense con encadenamiento criptográfico SHA-256 (UNE 71505 / 71506)."""

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.core.database import get_case_db

_AUDIT_LOCK = threading.Lock()


def utc_now_iso() -> str:
    """Devuelve la marca temporal actual en UTC formato ISO-8601."""
    return datetime.now(timezone.utc).isoformat()


def _compute_entry_hash(
    prev_hash: str,
    timestamp_utc: str,
    actor: str,
    action: str,
    module: str,
    command: str,
    details_json: str,
) -> str:
    payload = f"{prev_hash}|{timestamp_utc}|{actor}|{action}|{module}|{command}|{details_json}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def log_audit_event(
    case_db_path: Path,
    actor: str,
    action: str,
    module: str = "system",
    command: str = "",
    details: dict[str, Any] | None = None,
    status: str = "ok",
) -> int:
    """Registra una entrada inmutable y encadenada con SHA-256 en audit_log del caso."""
    timestamp = utc_now_iso()
    details_str = json.dumps(details or {}, ensure_ascii=False)

    with _AUDIT_LOCK:
        with get_case_db(case_db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            last = conn.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = str(last["entry_hash"]) if (last and last["entry_hash"]) else "GENESIS"
            entry_hash = _compute_entry_hash(prev_hash, timestamp, actor, action, module, command, details_str)
            cursor = conn.execute(
                """
                INSERT INTO audit_log (
                    timestamp_utc, actor, action, module, command, details_json, status, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (timestamp, actor, action, module, command, details_str, status, prev_hash, entry_hash),
            )
            return int(cursor.lastrowid)


def verify_audit_chain(case_db_path: Path) -> dict[str, Any]:
    """Recorre toda la tabla audit_log recalculando cada SHA-256 para validar integridad."""
    with get_case_db(case_db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, timestamp_utc, actor, action, module, command, details_json, prev_hash, entry_hash
            FROM audit_log
            ORDER BY id ASC
            """
        ).fetchall()

    total = len(rows)
    if total == 0:
        return {
            "valid": True,
            "total_entries": 0,
            "verified_entries": 0,
            "broken_at_id": None,
            "last_hash": "GENESIS",
        }

    expected_prev = "GENESIS"
    verified = 0
    last_hash = "GENESIS"

    for row in rows:
        row_id = int(row["id"])
        row_prev = str(row["prev_hash"] or "")
        row_hash = str(row["entry_hash"] or "")
        expected_hash = _compute_entry_hash(
            expected_prev,
            str(row["timestamp_utc"] or ""),
            str(row["actor"] or ""),
            str(row["action"] or ""),
            str(row["module"] or ""),
            str(row["command"] or ""),
            str(row["details_json"] or "{}"),
        )
        if row_prev != expected_prev or row_hash != expected_hash:
            return {
                "valid": False,
                "total_entries": total,
                "verified_entries": verified,
                "broken_at_id": row_id,
                "last_hash": last_hash,
            }
        verified += 1
        expected_prev = row_hash
        last_hash = row_hash

    return {
        "valid": True,
        "total_entries": total,
        "verified_entries": verified,
        "broken_at_id": None,
        "last_hash": last_hash,
    }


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
