"""Endpoints REST para la Galería Multimedia con Metadatos EXIF/GPS."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import FileResponse, Response

from backend.api.filesystem import _resolve_evidence_root, _safe_rel_path
from backend.core.case_manager import CaseManager
from backend.core.database import get_case_db
from backend.modules.common import hidden_subprocess_kwargs
from backend.modules.registry import get_saved_tool_path, plugin_registry

router = APIRouter(prefix="/api/cases/{case_id}/media", tags=["media"])
case_manager = CaseManager()

IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp"}
VIDEO_EXTS = {".mp4", ".mov"}
MEDIA_EXTS = IMAGE_EXTS | VIDEO_EXTS


def _get_case_db(case_id: str) -> Path:
    case = case_manager.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Caso no encontrado")
    return Path(case["db_path"])


def _resolve_media_file(db_path: Path, evidence_id: str, rel_path: str) -> tuple[str, Path]:
    ev_id, root_dir, _src = _resolve_evidence_root(db_path, evidence_id)
    if root_dir is None:
        raise HTTPException(status_code=404, detail="Almacenamiento extraído no disponible")
    rel = _safe_rel_path(rel_path)
    target = root_dir / rel
    try:
        target.resolve().relative_to(root_dir.resolve())
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Ruta inválida") from exc
    if not target.is_file():
        raise HTTPException(status_code=404, detail="Archivo multimedia no encontrado")
    return ev_id, target


def _dms_to_deg(dms: Any, ref: str) -> float | None:
    try:
        d = float(dms[0])
        m = float(dms[1])
        s = float(dms[2])
        val = d + (m / 60.0) + (s / 3600.0)
        if ref in ("S", "W"):
            val = -val
        return round(val, 6)
    except Exception:
        return None


def _extract_pillow_exif(file_path: Path) -> dict[str, Any]:
    out: dict[str, Any] = {"width": None, "height": None, "exif": {}, "gps": None}
    try:
        from PIL import ExifTags, Image

        with Image.open(file_path) as img:
            out["width"], out["height"] = img.size
            raw_exif = img.getexif()
            if raw_exif:
                exif_dict: dict[str, Any] = {}
                gps_raw: dict[str, Any] = {}
                for k, v in raw_exif.items():
                    tag_name = ExifTags.TAGS.get(k, str(k))
                    if tag_name == "GPSInfo" and isinstance(v, dict):
                        for gk, gv in v.items():
                            gps_raw[ExifTags.GPSTAGS.get(gk, str(gk))] = gv
                    else:
                        exif_dict[str(tag_name)] = str(v)[:200]
                out["exif"] = exif_dict
                if "GPSLatitude" in gps_raw and "GPSLongitude" in gps_raw:
                    lat = _dms_to_deg(gps_raw["GPSLatitude"], str(gps_raw.get("GPSLatitudeRef", "N")))
                    lon = _dms_to_deg(gps_raw["GPSLongitude"], str(gps_raw.get("GPSLongitudeRef", "E")))
                    if lat is not None and lon is not None:
                        out["gps"] = {"lat": lat, "lon": lon}
    except Exception:
        pass
    return out


@router.get("")
def list_media(
    case_id: str,
    evidence_id: str = Query(""),
    media_type: str = Query("all"),  # all | image | video
    limit: int = Query(60, ge=1, le=300),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    db_path = _get_case_db(case_id)
    with get_case_db(db_path) as conn:
        if evidence_id and evidence_id != "all":
            ev_rows = conn.execute("SELECT evidence_id, source_path FROM evidences WHERE evidence_id = ?", (evidence_id,)).fetchall()
        else:
            ev_rows = conn.execute("SELECT evidence_id, source_path FROM evidences ORDER BY acquired_at_utc ASC").fetchall()

    allowed = IMAGE_EXTS if media_type == "image" else (VIDEO_EXTS if media_type == "video" else MEDIA_EXTS)
    items: list[dict[str, Any]] = []
    for ev in ev_rows:
        ev_id = str(ev["evidence_id"])
        src_p = Path(ev["source_path"]) if ev["source_path"] else None
        ext_dir = db_path.parent / "extracted" / ev_id
        if not ext_dir.is_dir() and src_p:
            alt = db_path.parent / "extracted" / src_p.stem
            if alt.is_dir():
                ext_dir = alt
        root = ext_dir if ext_dir.is_dir() else (src_p if (src_p and src_p.is_dir()) else None)
        if root is None:
            continue
        for f in root.rglob("*"):
            if f.is_file() and f.suffix.lower() in allowed:
                rel = "/" + f.relative_to(root).as_posix()
                ext = f.suffix.lower()
                items.append({
                    "evidence_id": ev_id,
                    "name": f.name,
                    "path": rel,
                    "extension": ext,
                    "media_type": "video" if ext in VIDEO_EXTS else "image",
                    "size_bytes": int(f.stat().st_size),
                })

    items.sort(key=lambda x: x["name"].lower())
    total = len(items)
    return {"total": total, "limit": limit, "offset": offset, "items": items[offset : offset + limit]}


@router.get("/thumbnail")
def get_media_thumbnail(
    case_id: str,
    evidence_id: str = Query(...),
    path: str = Query(...),
):
    db_path = _get_case_db(case_id)
    ev_id, target = _resolve_media_file(db_path, evidence_id, path)

    if target.suffix.lower() in VIDEO_EXTS:
        svg = '<svg xmlns="http://www.w3.org/2000/svg" width="160" height="120"><rect width="160" height="120" fill="#111827"/><polygon points="65,40 105,60 65,80" fill="#ffffff"/></svg>'
        return Response(content=svg, media_type="image/svg+xml")

    thumb_dir = db_path.parent / "thumbnails"
    thumb_dir.mkdir(parents=True, exist_ok=True)
    key = hashlib.sha1(f"{ev_id}:{path}:{target.stat().st_size}".encode("utf-8")).hexdigest()
    thumb_path = thumb_dir / f"{key}.jpg"

    if not thumb_path.is_file():
        try:
            from PIL import Image

            with Image.open(target) as img:
                img = img.convert("RGB")
                img.thumbnail((280, 280))
                img.save(thumb_path, format="JPEG", quality=80)
        except Exception:
            return FileResponse(path=str(target))

    return FileResponse(path=str(thumb_path), media_type="image/jpeg")


@router.get("/raw")
def get_media_raw(
    case_id: str,
    evidence_id: str = Query(...),
    path: str = Query(...),
):
    db_path = _get_case_db(case_id)
    _ev_id, target = _resolve_media_file(db_path, evidence_id, path)
    return FileResponse(path=str(target))


@router.get("/metadata")
def get_media_metadata(
    case_id: str,
    evidence_id: str = Query(...),
    path: str = Query(...),
) -> dict[str, Any]:
    db_path = _get_case_db(case_id)
    ev_id, target = _resolve_media_file(db_path, evidence_id, path)

    h = hashlib.sha256()
    with target.open("rb") as f:
        while blk := f.read(1024 * 1024):
            h.update(blk)

    meta: dict[str, Any] = {
        "evidence_id": ev_id,
        "name": target.name,
        "path": f"/{_safe_rel_path(path)}",
        "size_bytes": int(target.stat().st_size),
        "sha256": h.hexdigest(),
        "width": None,
        "height": None,
        "exif": {},
        "gps": None,
        "extractor": "native",
    }

    exiftool_exe = get_saved_tool_path(plugin_registry, "exiftool")
    if exiftool_exe and Path(exiftool_exe).is_file():
        try:
            proc = subprocess.run(
                [exiftool_exe, "-json", "-n", str(target)],
                capture_output=True,
                text=True,
                timeout=15,
                **hidden_subprocess_kwargs(),
            )
            if proc.returncode == 0 and proc.stdout.strip():
                arr = json.loads(proc.stdout)
                if arr and isinstance(arr[0], dict):
                    raw_et = arr[0]
                    meta["extractor"] = "exiftool"
                    meta["width"] = raw_et.get("ImageWidth")
                    meta["height"] = raw_et.get("ImageHeight")
                    if "GPSLatitude" in raw_et and "GPSLongitude" in raw_et:
                        meta["gps"] = {"lat": raw_et["GPSLatitude"], "lon": raw_et["GPSLongitude"]}
                    meta["exif"] = {k: str(v)[:200] for k, v in raw_et.items() if k not in ("SourceFile", "Directory")}
                    return meta
        except Exception:
            pass

    pil_meta = _extract_pillow_exif(target)
    meta["width"] = pil_meta["width"]
    meta["height"] = pil_meta["height"]
    meta["exif"] = pil_meta["exif"]
    meta["gps"] = pil_meta["gps"]
    return meta
