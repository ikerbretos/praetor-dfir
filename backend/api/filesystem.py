"""Endpoints REST para el Explorador de Sistema de Archivos y Visor Hexadecimal."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path, PurePosixPath
import re
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel

from backend.core.audit import log_audit_event
from backend.core.case_manager import CaseManager
from backend.core.database import get_case_db
from backend.core.forensic_image import (
    IMAGE_EXTS,
    ForensicImageSession,
    get_bitlocker_keys_for_evidence,
    inspect_image_partitions,
    list_vss_snapshots,
    set_bitlocker_key,
    verify_bitlocker_unlock,
)

router = APIRouter(prefix="/api/cases/{case_id}/filesystem", tags=["filesystem"])
case_manager = CaseManager()

_STRINGS_RE = re.compile(rb"[ -~]{4,}")


def _get_case_and_db(case_id: str) -> tuple[dict[str, Any], Path]:
    case = case_manager.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Caso no encontrado")
    return case, Path(case["db_path"])


def _resolve_evidence_root(db_path: Path, evidence_id: str | None) -> tuple[str, Path | None, Path | None]:
    """Devuelve (evidence_id, extracted_dir_if_exists, source_path_if_exists)."""
    with get_case_db(db_path) as conn:
        if evidence_id and evidence_id != "all":
            row = conn.execute("SELECT evidence_id, source_path FROM evidences WHERE evidence_id = ?", (evidence_id,)).fetchone()
        else:
            row = conn.execute("SELECT evidence_id, source_path FROM evidences ORDER BY acquired_at_utc ASC LIMIT 1").fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Evidencia no encontrada en el caso")
    ev_id = str(row["evidence_id"])
    src_p = Path(row["source_path"]) if row["source_path"] else None
    ext_dir = db_path.parent / "extracted" / ev_id
    if not ext_dir.is_dir() and src_p:
        alt_dir = db_path.parent / "extracted" / src_p.stem
        if alt_dir.is_dir():
            ext_dir = alt_dir
    if ext_dir.is_dir():
        return ev_id, ext_dir, src_p
    if src_p and src_p.is_dir():
        return ev_id, src_p, src_p
    return ev_id, None, src_p


def _safe_rel_path(rel_path: str) -> str:
    cleaned = (rel_path or "/").replace("\\", "/").strip()
    parts = [p for p in PurePosixPath(cleaned).parts if p not in ("", "/", ".", "..")]
    return "/".join(parts)


def _iso_from_ts(ts: float | None) -> str:
    if not ts or ts <= 0:
        return ""
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    except Exception:
        return ""


def _build_file_entry(file_path: Path, virtual_path: str) -> dict[str, Any]:
    st = file_path.stat()
    return {
        "name": file_path.name,
        "path": virtual_path,
        "type": "file",
        "size": int(st.st_size),
        "extension": file_path.suffix.lower(),
        "modified_utc": _iso_from_ts(st.st_mtime),
        "accessed_utc": _iso_from_ts(st.st_atime),
        "created_utc": _iso_from_ts(st.st_ctime),
    }


def _hex_response_from_bytes(
    ev_id: str,
    virtual_path: str,
    name: str,
    total_size: int,
    offset: int,
    chunk: bytes,
    sha256_hex: str,
    sha256_scope: str,
    modified_utc: str,
) -> dict[str, Any]:
    hex_lines: list[dict[str, str]] = []
    for i in range(0, len(chunk), 16):
        row = chunk[i : i + 16]
        hex_part = " ".join(f"{b:02X}" for b in row)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in row)
        hex_lines.append({
            "offset": f"{offset + i:08X}",
            "hex": hex_part,
            "ascii": ascii_part,
        })

    strings_found = [m.group(0).decode("ascii", errors="replace") for m in _STRINGS_RE.finditer(chunk)][:250]

    return {
        "evidence_id": ev_id,
        "path": virtual_path,
        "name": name,
        "total_size": total_size,
        "offset": offset,
        "length": len(chunk),
        "sha256": sha256_hex,
        "sha256_scope": sha256_scope,
        "modified_utc": modified_utc,
        "hex_lines": hex_lines,
        "strings": strings_found,
    }


class BitlockerUnlockRequest(BaseModel):
    evidence_id: str
    partition_index: int = 0
    recovery_key: str
    actor: str = "perito"


@router.get("/partitions")
def get_filesystem_partitions(case_id: str, evidence_id: str = Query("")) -> dict[str, Any]:
    _case, db_path = _get_case_and_db(case_id)
    ev_id, _root_dir, src_path = _resolve_evidence_root(db_path, evidence_id)
    is_img = bool(src_path and src_path.is_file() and src_path.suffix.lower() in IMAGE_EXTS)
    if not is_img or src_path is None:
        return {"evidence_id": ev_id, "is_image": False, "partitions": []}
    keys = get_bitlocker_keys_for_evidence(case_id, ev_id)
    try:
        parts = inspect_image_partitions(src_path, recovery_keys=keys)
    except Exception:
        parts = []
    return {"evidence_id": ev_id, "is_image": True, "partitions": parts}


@router.post("/unlock")
def unlock_bitlocker_partition(case_id: str, payload: BitlockerUnlockRequest) -> dict[str, Any]:
    _case, db_path = _get_case_and_db(case_id)
    ev_id, _root_dir, src_path = _resolve_evidence_root(db_path, payload.evidence_id)
    if not src_path or not src_path.is_file():
        raise HTTPException(status_code=404, detail="Imagen forense no encontrada para desbloquear")
    try:
        verify_bitlocker_unlock(src_path, payload.partition_index, payload.recovery_key)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error al desbloquear volumen BitLocker: {exc}") from exc

    # Guardar clave únicamente en RAM (nunca en SQLite/disco ni en audit_log)
    set_bitlocker_key(case_id, ev_id, payload.partition_index, payload.recovery_key)
    log_audit_event(
        case_db_path=db_path,
        actor=payload.actor,
        action="bitlocker_unlock",
        module="filesystem",
        details={
            "evidence_id": ev_id,
            "partition_index": payload.partition_index,
            "unlocked": True,
        },
    )
    return {"status": "unlocked", "unlocked": True, "partition_index": payload.partition_index}


@router.get("/vss")
def get_vss_snapshots(
    case_id: str,
    evidence_id: str = Query(""),
    partition_index: int = Query(0, ge=0),
) -> dict[str, Any]:
    _case, db_path = _get_case_and_db(case_id)
    ev_id, _root_dir, src_path = _resolve_evidence_root(db_path, evidence_id)
    if not src_path or not src_path.is_file() or src_path.suffix.lower() not in IMAGE_EXTS:
        return {"evidence_id": ev_id, "partition_index": partition_index, "snapshots": []}
    keys = get_bitlocker_keys_for_evidence(case_id, ev_id)
    snaps = list_vss_snapshots(src_path, partition_index=partition_index, recovery_keys=keys)
    return {"evidence_id": ev_id, "partition_index": partition_index, "snapshots": snaps}


@router.get("/tree")
def get_filesystem_tree(
    case_id: str,
    evidence_id: str = Query(""),
    path: str = Query("/"),
    partition_index: int | None = Query(None),
    vss_index: int | None = Query(None),
) -> dict[str, Any]:
    _case, db_path = _get_case_and_db(case_id)
    ev_id, root_dir, src_path = _resolve_evidence_root(db_path, evidence_id)
    rel = _safe_rel_path(path)

    entries: list[dict[str, Any]] = []
    source_mode = "extracted"

    if root_dir is not None:
        target = (root_dir / rel) if rel else root_dir
        try:
            target.resolve().relative_to(root_dir.resolve())
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Ruta fuera del volumen de evidencia") from exc
        if not target.exists() or not target.is_dir():
            raise HTTPException(status_code=404, detail="Directorio no encontrado")

        for child in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            try:
                st = child.stat()
                is_dir = child.is_dir()
                child_rel = f"/{rel}/{child.name}" if rel else f"/{child.name}"
                entries.append({
                    "name": child.name,
                    "path": child_rel,
                    "type": "dir" if is_dir else "file",
                    "size": 0 if is_dir else int(st.st_size),
                    "extension": "" if is_dir else child.suffix.lower(),
                    "modified_utc": _iso_from_ts(st.st_mtime),
                    "accessed_utc": _iso_from_ts(st.st_atime),
                    "created_utc": _iso_from_ts(st.st_ctime),
                })
            except Exception:
                continue
    elif src_path and src_path.is_file() and src_path.suffix.lower() in IMAGE_EXTS:
        try:
            keys = get_bitlocker_keys_for_evidence(case_id, ev_id)
            with ForensicImageSession(
                src_path,
                partition_index=partition_index,
                vss_index=vss_index,
                recovery_keys=keys,
            ) as session:
                source_mode = f"{session.engine_name}_vss" if vss_index is not None else f"{session.engine_name}_image"
                for ent in session.list_dir(rel):
                    entries.append({
                        "name": ent.name,
                        "path": ent.path,
                        "type": "dir" if ent.is_dir else "file",
                        "size": ent.size,
                        "extension": "" if ent.is_dir else Path(ent.name).suffix.lower(),
                        "modified_utc": ent.modified_utc,
                        "accessed_utc": ent.accessed_utc,
                        "created_utc": ent.created_utc,
                    })
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Error leyendo imagen forense: {exc}") from exc
    elif src_path and src_path.is_file():
        # Evidencia individual (.eml, .pst, .ost, .msg, .evtx, etc.)
        source_mode = "single_file"
        attach_root = db_path.parent / "artifacts"
        if not rel:
            entries.append(_build_file_entry(src_path, f"/{src_path.name}"))
            email_att_dir = attach_root / "email_attachments"
            if email_att_dir.is_dir() and any(email_att_dir.iterdir()):
                entries.append({
                    "name": "email_attachments",
                    "path": "/email_attachments",
                    "type": "dir",
                    "size": 0,
                    "extension": "",
                    "modified_utc": _iso_from_ts(email_att_dir.stat().st_mtime),
                    "accessed_utc": "",
                    "created_utc": "",
                })
        elif rel == "email_attachments" and (attach_root / "email_attachments").is_dir():
            att_dir = attach_root / "email_attachments"
            for child in sorted(att_dir.iterdir(), key=lambda p: p.name.lower()):
                if child.is_file():
                    entries.append(_build_file_entry(child, f"/email_attachments/{child.name}"))
        else:
            raise HTTPException(status_code=404, detail="Directorio no encontrado")
    else:
        raise HTTPException(status_code=404, detail="No hay carpeta extraída, imagen ni archivo accesible para esta evidencia")

    return {
        "evidence_id": ev_id,
        "path": f"/{rel}" if rel else "/",
        "source_mode": source_mode,
        "entries": entries[:2000],
    }


@router.get("/hex")
def get_filesystem_hex(
    case_id: str,
    evidence_id: str = Query(""),
    path: str = Query(...),
    offset: int = Query(0, ge=0),
    length: int = Query(4096, ge=256, le=16384),
    partition_index: int | None = Query(None),
    vss_index: int | None = Query(None),
) -> dict[str, Any]:
    _case, db_path = _get_case_and_db(case_id)
    ev_id, root_dir, src_path = _resolve_evidence_root(db_path, evidence_id)
    rel = _safe_rel_path(path)

    if root_dir is not None:
        target = root_dir / rel
        try:
            target.resolve().relative_to(root_dir.resolve())
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Ruta inválida") from exc
        if not target.is_file():
            raise HTTPException(status_code=404, detail="Archivo no encontrado")
        return _read_local_file_hex(ev_id, f"/{rel}", target, offset, length)

    if src_path and src_path.is_file() and src_path.suffix.lower() in IMAGE_EXTS:
        try:
            keys = get_bitlocker_keys_for_evidence(case_id, ev_id)
            with ForensicImageSession(
                src_path,
                partition_index=partition_index,
                vss_index=vss_index,
                recovery_keys=keys,
            ) as session:
                chunk, total_size, mtime_iso = session.read_file_bytes(rel, offset=offset, length=length)
                sha_hex, scope = session.read_file_sha256(rel, chunk, total_size)
                return _hex_response_from_bytes(
                    ev_id=ev_id,
                    virtual_path=f"/{rel}",
                    name=PurePosixPath(rel).name,
                    total_size=total_size,
                    offset=offset,
                    chunk=chunk,
                    sha256_hex=sha_hex,
                    sha256_scope=scope,
                    modified_utc=mtime_iso,
                )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Error leyendo archivo de imagen: {exc}") from exc

    if src_path and src_path.is_file():
        if rel == src_path.name:
            return _read_local_file_hex(ev_id, f"/{src_path.name}", src_path, offset, length)
        if rel.startswith("email_attachments/"):
            att_root = (db_path.parent / "artifacts" / "email_attachments").resolve()
            candidate = (db_path.parent / "artifacts" / rel).resolve()
            try:
                candidate.relative_to(att_root)
            except Exception as exc:
                raise HTTPException(status_code=400, detail="Ruta inválida") from exc
            if candidate.is_file():
                return _read_local_file_hex(ev_id, f"/{rel}", candidate, offset, length)
        raise HTTPException(status_code=404, detail="Archivo no encontrado en evidencia individual")

    raise HTTPException(status_code=404, detail="Archivo no disponible")


def _read_local_file_hex(ev_id: str, virtual_path: str, target: Path, offset: int, length: int) -> dict[str, Any]:
    st = target.stat()
    total_size = int(st.st_size)

    with target.open("rb") as f:
        f.seek(offset)
        chunk = f.read(length)

    h = hashlib.sha256()
    if total_size <= 100 * 1024 * 1024:
        with target.open("rb") as f:
            while blk := f.read(1024 * 1024):
                h.update(blk)
        sha256_scope = "file"
    else:
        h.update(chunk)
        sha256_scope = "chunk"

    return _hex_response_from_bytes(
        ev_id=ev_id,
        virtual_path=virtual_path,
        name=target.name,
        total_size=total_size,
        offset=offset,
        chunk=chunk,
        sha256_hex=h.hexdigest(),
        sha256_scope=sha256_scope,
        modified_utc=_iso_from_ts(st.st_mtime),
    )


@router.get("/download")
def download_filesystem_file(
    case_id: str,
    evidence_id: str = Query(""),
    path: str = Query(...),
    partition_index: int | None = Query(None),
    vss_index: int | None = Query(None),
) -> Response:
    """Extrae y descarga un archivo en modo solo lectura desde imagen, VSS o carpeta."""
    _case, db_path = _get_case_and_db(case_id)
    ev_id, root_dir, src_path = _resolve_evidence_root(db_path, evidence_id)
    rel = _safe_rel_path(path)
    fname = PurePosixPath(rel).name or "archivo.bin"

    if root_dir is not None:
        target = root_dir / rel
        try:
            target.resolve().relative_to(root_dir.resolve())
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Ruta inválida") from exc
        if not target.is_file():
            raise HTTPException(status_code=404, detail="Archivo no encontrado")
        data = target.read_bytes()
    elif src_path and src_path.is_file() and src_path.suffix.lower() in IMAGE_EXTS:
        keys = get_bitlocker_keys_for_evidence(case_id, ev_id)
        try:
            with ForensicImageSession(
                src_path,
                partition_index=partition_index,
                vss_index=vss_index,
                recovery_keys=keys,
            ) as session:
                data, _, _ = session.read_file_bytes(rel, offset=0, length=None)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
    elif src_path and src_path.is_file() and rel == src_path.name:
        data = src_path.read_bytes()
    else:
        raise HTTPException(status_code=404, detail="Archivo no disponible")

    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )
