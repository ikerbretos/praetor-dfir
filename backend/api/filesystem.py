"""Endpoints REST para el Explorador de Sistema de Archivos y Visor Hexadecimal."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path, PurePosixPath
import re
from typing import Any

from fastapi import APIRouter, HTTPException, Query

from backend.core.case_manager import CaseManager
from backend.core.database import get_case_db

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


@router.get("/tree")
def get_filesystem_tree(
    case_id: str,
    evidence_id: str = Query(""),
    path: str = Query("/"),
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
    elif src_path and src_path.is_file():
        # Navegación directa vía pytsk3/pyewf sobre imagen .E01/.raw
        source_mode = "tsk_image"
        from backend.modules.evidence_tsk import E01_EXTS, _import_forensic_libs, _open_ewf_img_info, _open_filesystems

        is_e01 = src_path.suffix.lower() in E01_EXTS
        ewf_handle = None
        img_info = None
        try:
            pytsk3, pyewf = _import_forensic_libs(require_pyewf=is_e01)
            if is_e01:
                img_info, ewf_handle = _open_ewf_img_info(pytsk3, pyewf, src_path)
            else:
                img_info = pytsk3.Img_Info(str(src_path))
            fs_handles = _open_filesystems(pytsk3, img_info)
            dir_type = getattr(pytsk3, "TSK_FS_META_TYPE_DIR", 2)
            tsk_path = f"/{rel}" if rel else "/"
            for _off, fs_info in fs_handles:
                try:
                    directory = fs_info.open_dir(path=tsk_path)
                except Exception:
                    continue
                for entry in directory:
                    raw_name = getattr(getattr(entry, "info", None), "name", None)
                    nb = getattr(raw_name, "name", b"")
                    name_str = nb.decode("utf-8", errors="replace") if isinstance(nb, (bytes, bytearray)) else str(nb)
                    if not name_str or name_str in (".", "..", "$OrphanFiles"):
                        continue
                    meta = getattr(entry.info, "meta", None)
                    if meta is None:
                        continue
                    is_dir = getattr(meta, "type", None) == dir_type
                    child_rel = f"/{rel}/{name_str}" if rel else f"/{name_str}"
                    entries.append({
                        "name": name_str,
                        "path": child_rel,
                        "type": "dir" if is_dir else "file",
                        "size": 0 if is_dir else int(getattr(meta, "size", 0) or 0),
                        "extension": "" if is_dir else Path(name_str).suffix.lower(),
                        "modified_utc": _iso_from_ts(getattr(meta, "mtime", None)),
                        "accessed_utc": _iso_from_ts(getattr(meta, "atime", None)),
                        "created_utc": _iso_from_ts(getattr(meta, "crtime", None)),
                    })
                break
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Error leyendo imagen forense: {exc}") from exc
        finally:
            try:
                if img_info and hasattr(img_info, "close"):
                    img_info.close()
                if ewf_handle and hasattr(ewf_handle, "close"):
                    ewf_handle.close()
            except Exception:
                pass
    else:
        raise HTTPException(status_code=404, detail="No hay carpeta extraída ni imagen accesible para esta evidencia")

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
) -> dict[str, Any]:
    _case, db_path = _get_case_and_db(case_id)
    ev_id, root_dir, _src_path = _resolve_evidence_root(db_path, evidence_id)
    if root_dir is None:
        raise HTTPException(status_code=404, detail="Archivo no disponible en almacenamiento extraído")

    rel = _safe_rel_path(path)
    target = root_dir / rel
    try:
        target.resolve().relative_to(root_dir.resolve())
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Ruta inválida") from exc
    if not target.is_file():
        raise HTTPException(status_code=404, detail="Archivo no encontrado")

    st = target.stat()
    total_size = int(st.st_size)

    with target.open("rb") as f:
        f.seek(offset)
        chunk = f.read(length)

    # SHA-256 bajo demanda (streaming hasta 100 MB; para archivos >100 MB, hash del bloque)
    h = hashlib.sha256()
    if total_size <= 100 * 1024 * 1024:
        with target.open("rb") as f:
            while blk := f.read(1024 * 1024):
                h.update(blk)
        sha256_scope = "file"
    else:
        h.update(chunk)
        sha256_scope = "chunk"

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
        "path": f"/{rel}",
        "name": target.name,
        "total_size": total_size,
        "offset": offset,
        "length": len(chunk),
        "sha256": h.hexdigest(),
        "sha256_scope": sha256_scope,
        "modified_utc": _iso_from_ts(st.st_mtime),
        "hex_lines": hex_lines,
        "strings": strings_found,
    }
