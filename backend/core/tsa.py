"""Sellado de Tiempo RFC 3161 (TSA) 100% opt-in en Python puro.

Política estricta de privacidad/red:
NUNCA contacta ninguna TSA automáticamente. Solo envía el digest SHA-256
(nunca archivos ni contenido del caso) cuando el perito lo solicita de forma explícita.
"""

from __future__ import annotations

import hashlib
import logging
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from backend.core.audit import log_audit_event, utc_now_iso, verify_audit_chain
from backend.core.database import get_case_db, get_global_db, init_global_db

logger = logging.getLogger(__name__)

DEFAULT_TSA_URL = "https://freetsa.org/tsr"

# OID SHA-256: 2.16.840.1.101.3.4.2.1 + NULL -> AlgorithmIdentifier DER
_SHA256_ALG_ID_DER = bytes.fromhex("300d06096086480165030402010500")


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(value)) + value


def _der_int(val: int) -> bytes:
    if val == 0:
        return _der_tlv(0x02, b"\x00")
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def build_timestamp_request_der(sha256_hex: str, nonce: int | None = None) -> bytes:
    """Construye un TimeStampReq (RFC 3161) en DER para un digest SHA-256 hexadecimal."""
    clean = (sha256_hex or "").strip().lower()
    if len(clean) != 64:
        raise ValueError("El hash SHA-256 debe tener exactamente 64 caracteres hexadecimales.")
    digest = bytes.fromhex(clean)

    nonce_val = int.from_bytes(os.urandom(8), "big") if nonce is None else int(nonce)
    version = _der_int(1)
    message_imprint = _der_tlv(0x30, _SHA256_ALG_ID_DER + _der_tlv(0x04, digest))
    nonce_der = _der_int(nonce_val)
    cert_req = _der_tlv(0x01, b"\xff")  # BOOLEAN TRUE
    return _der_tlv(0x30, version + message_imprint + nonce_der + cert_req)


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise ValueError("ASN.1 DER truncado")
    tag = data[offset]
    pos = offset + 1
    if pos >= len(data):
        raise ValueError("Longitud ASN.1 DER truncada")
    first = data[pos]
    pos += 1
    if first & 0x80:
        num_oct = first & 0x7F
        if num_oct == 0 or pos + num_oct > len(data):
            raise ValueError("Longitud extendida ASN.1 inválida")
        length = int.from_bytes(data[pos : pos + num_oct], "big")
        pos += num_oct
    else:
        length = first
    if pos + length > len(data):
        raise ValueError("Valor ASN.1 excede el tamaño del buffer")
    return tag, data[pos : pos + length], pos + length


def parse_timestamp_response_der(tsr_bytes: bytes) -> dict[str, Any]:
    """Valida una respuesta TimeStampResp (RFC 3161) y extrae PKIStatus y existencia de token."""
    if not tsr_bytes:
        raise ValueError("Respuesta TSA vacía")
    outer_tag, outer_val, _ = _read_tlv(tsr_bytes, 0)
    if outer_tag != 0x30:
        raise ValueError("TimeStampResp no comienza con SEQUENCE DER")

    st_tag, st_val, next_off = _read_tlv(outer_val, 0)
    if st_tag != 0x30:
        raise ValueError("PKIStatusInfo inválido en TimeStampResp")

    int_tag, int_val, _ = _read_tlv(st_val, 0)
    if int_tag != 0x02 or not int_val:
        raise ValueError("PKIStatus faltante en TimeStampResp")

    pki_status = int.from_bytes(int_val, "big", signed=False)
    status_names = {
        0: "granted",
        1: "grantedWithMods",
        2: "rejection",
        3: "waiting",
        4: "revocationWarning",
        5: "revocationNotification",
    }
    status_label = status_names.get(pki_status, f"unknown_{pki_status}")
    has_token = next_off < len(outer_val)
    return {
        "pki_status": pki_status,
        "status": status_label,
        "granted": pki_status in (0, 1) and has_token,
        "has_token": has_token,
    }


def get_configured_tsa_url() -> str:
    init_global_db()
    with get_global_db() as conn:
        row = conn.execute("SELECT value FROM app_settings WHERE key = 'tsa_url'").fetchone()
        if row and str(row["value"]).strip():
            return str(row["value"]).strip()
    return DEFAULT_TSA_URL


def set_configured_tsa_url(tsa_url: str) -> str:
    init_global_db()
    clean = (tsa_url or "").strip() or DEFAULT_TSA_URL
    now = utc_now_iso()
    with get_global_db() as conn:
        conn.execute(
            """
            INSERT INTO app_settings (key, value, updated_at_utc)
            VALUES ('tsa_url', ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at_utc = excluded.updated_at_utc
            """,
            (clean, now),
        )
    return clean


def _resolve_seal_target(case_db_path: Path, target_type: str) -> tuple[str, str, str]:
    """Devuelve (resolved_type, target_name, sha256_hex) para sellar."""
    t_norm = (target_type or "audit_chain").strip().lower()
    if t_norm == "audit_chain":
        chain = verify_audit_chain(case_db_path)
        if not chain["valid"]:
            raise ValueError(f"La cadena de auditoría está corrupta en entrada #{chain['broken_at_id']}; no se debe sellar.")
        last_hash = str(chain.get("last_hash") or "")
        if len(last_hash) != 64:
            # Si aún no había entradas con hash, hashear GENESIS
            last_hash = hashlib.sha256(b"GENESIS").hexdigest()
        return "audit_chain", f"Cadena Audit Trail ({chain['total_entries']} entradas)", last_hash

    if t_norm in ("report_pdf", "report_docx", "latest_report"):
        reports_dir = case_db_path.parent / "reports"
        candidates: list[Path] = []
        if reports_dir.is_dir():
            if t_norm == "report_pdf":
                candidates = sorted(reports_dir.glob("*.pdf"), key=lambda p: p.stat().st_mtime, reverse=True)
            elif t_norm == "report_docx":
                candidates = sorted(reports_dir.glob("*.docx"), key=lambda p: p.stat().st_mtime, reverse=True)
            else:
                candidates = sorted(
                    [*reports_dir.glob("*.pdf"), *reports_dir.glob("*.docx")],
                    key=lambda p: p.stat().st_mtime,
                    reverse=True,
                )
        if not candidates:
            raise FileNotFoundError("No hay ningún informe PDF/DOCX generado todavía en este caso.")
        chosen = candidates[0]
        h = hashlib.sha256()
        with chosen.open("rb") as fh:
            while blk := fh.read(1024 * 1024):
                h.update(blk)
        return ("report_pdf" if chosen.suffix.lower() == ".pdf" else "report_docx"), chosen.name, h.hexdigest()

    raise ValueError(f"Tipo de objetivo TSA no soportado: {target_type}")


def seal_case_hash_with_tsa(
    case_db_path: Path,
    target_type: str = "audit_chain",
    tsa_url: str | None = None,
    actor: str = "perito",
) -> dict[str, Any]:
    """Envía únicamente el hash SHA-256 a la TSA configurada, valida TimeStampResp y guarda el .tsr."""
    resolved_type, target_name, sha256_hex = _resolve_seal_target(case_db_path, target_type)
    endpoint = (tsa_url or "").strip() or get_configured_tsa_url()

    tsq_bytes = build_timestamp_request_der(sha256_hex)
    req = urllib.request.Request(
        endpoint,
        data=tsq_bytes,
        method="POST",
        headers={
            "Content-Type": "application/timestamp-query",
            "Accept": "application/timestamp-reply",
            "User-Agent": "PRAETOR-DFIR-TSA/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            tsr_bytes = resp.read()
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Error conectando con la TSA ({endpoint}): {exc}") from exc

    parsed = parse_timestamp_response_der(tsr_bytes)
    if not parsed["granted"]:
        raise RuntimeError(f"La TSA rechazó la solicitud (status={parsed['status']})")

    ts_dir = case_db_path.parent / "timestamps"
    ts_dir.mkdir(parents=True, exist_ok=True)
    now_utc = utc_now_iso()
    stamp_slug = now_utc.replace(":", "-").replace("+", "_")[:19]
    tsr_path = ts_dir / f"{resolved_type}_{sha256_hex[:12]}_{stamp_slug}.tsr"
    tsr_path.write_bytes(tsr_bytes)

    with get_case_db(case_db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO timestamps (target_type, target_name, sha256_hash, tsa_url, tsr_path, timestamp_utc, status)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (resolved_type, target_name, sha256_hex, endpoint, str(tsr_path), now_utc, parsed["status"]),
        )
        row = conn.execute("SELECT * FROM timestamps WHERE id = ?", (cur.lastrowid,)).fetchone()

    log_audit_event(
        case_db_path=case_db_path,
        actor=actor,
        action="tsa_sealed",
        module="tsa",
        details={
            "target_type": resolved_type,
            "target_name": target_name,
            "sha256_hash": sha256_hex,
            "tsa_url": endpoint,
            "tsr_path": str(tsr_path),
            "status": parsed["status"],
        },
    )
    return dict(row)


def list_case_timestamps(case_db_path: Path) -> list[dict[str, Any]]:
    with get_case_db(case_db_path) as conn:
        rows = conn.execute("SELECT * FROM timestamps ORDER BY id DESC").fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            p = Path(str(item.get("tsr_path") or ""))
            item["tsr_exists"] = p.is_file()
            item["tsr_filename"] = p.name if p.name else f"seal_{item['id']}.tsr"
            out.append(item)
        return out
