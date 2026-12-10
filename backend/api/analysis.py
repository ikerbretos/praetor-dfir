"""Endpoints REST para consultas paginadas (artifacts, timeline, alerts) y CRUD de bookmarks."""

from pathlib import Path
import re
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from backend.core.audit import log_audit_event, utc_now_iso
from backend.core.case_manager import CaseManager
from backend.core.database import get_case_db, rebuild_fts_indexes

router = APIRouter(prefix="/api/cases/{case_id}", tags=["analysis"])
case_manager = CaseManager()


def _get_case_db_path(case_id: str) -> Path:
    case = case_manager.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Caso no encontrado")
    return Path(case["db_path"])


class BookmarkCreate(BaseModel):
    target_type: str = Field(..., pattern="^(artifact|alert|timeline)$")
    target_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    notes: str = ""
    tags: str = ""
    examiner: str = "perito"


class BookmarkUpdate(BaseModel):
    title: str | None = None
    notes: str | None = None
    tags: str | None = None
    examiner: str = "perito"


def _is_explorer_system_noise(d: dict[str, Any], cat: str) -> bool:
    s = (d.get("summary") or "").lower()
    p = (d.get("path") or "").lower()
    n = (d.get("name") or "").strip()
    if "spotlight-datavolume" in s and "parent_id" in s and "/" not in p and "\\" not in p:
        return True
    if cat == "Información del Sistema y Cuentas" and n.startswith("_") and "(deleted)" not in n.lower():
        return True
    return False


def _resolve_cat_sub_fast(
    artifact_id: str,
    source_module: str,
    artifact_type: str,
    target_os: str,
    path: str,
    summary: str,
) -> tuple[str, str]:
    from backend.core.artifact_registry import artifact_registry
    from backend.core.taxonomy import classify_subartifact

    if artifact_id:
        spec = artifact_registry.get(artifact_id)
        if spec:
            return spec.category, spec.artifact_type
    return classify_subartifact(
        source_module or "",
        artifact_type or "",
        target_os=target_os,
        raw_source=f"{path or ''} {summary or ''}",
    )


def _normalize_evidence_filter(evidence_id: str | None) -> str | None:
    ev = (evidence_id or "").strip()
    if not ev or ev.lower() == "all":
        return None
    return ev


def _load_classified_artifacts(
    db_path: Path,
    q: str | None = None,
    hide_system_noise: bool = False,
    evidence_id: str | None = None,
) -> tuple[list[dict[str, Any]], set[str]]:
    from backend.core.taxonomy import LABEL_TO_KEY, to_logical_path

    ev_filter = _normalize_evidence_filter(evidence_id)
    clauses: list[str] = []
    params: list[Any] = []
    if ev_filter:
        clauses.append("a.evidence_id = ?")
        params.append(ev_filter)
    if q and q.strip():
        clauses.append("a.id IN (SELECT rowid FROM artifacts_fts WHERE artifacts_fts MATCH ?)")
        params.append(q.strip())
    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

    with get_case_db(db_path) as conn:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(artifacts)").fetchall()}
        has_aid = "artifact_id" in cols
        has_osf = "os_family" in cols
        meta_row = conn.execute("SELECT value FROM case_metadata WHERE key = 'target_os'").fetchone()
        target_os = meta_row["value"] if meta_row else "any"
        sel_aid = "a.artifact_id" if has_aid else "'' AS artifact_id"
        sel_osf = "a.os_family" if has_osf else "'' AS os_family"
        rows = conn.execute(
            f"""
            SELECT a.id, a.evidence_id, a.artifact_type, a.source_module, a.timestamp_utc,
                   a.path, a.name, a.user, a.host, a.summary, a.severity,
                   {sel_aid}, {sel_osf}
            FROM artifacts a {where_sql}
            """,
            params,
        ).fetchall()
        b_rows = conn.execute("SELECT target_id FROM bookmarks WHERE target_type = 'artifact'").fetchall()
        b_ids = {str(r["target_id"]) for r in b_rows}

    result: list[dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        cat, sub = _resolve_cat_sub_fast(
            d.get("artifact_id") or "",
            d.get("source_module") or "",
            d.get("artifact_type") or "",
            d.get("os_family") or target_os,
            d.get("path") or "",
            d.get("summary") or "",
        )
        if hide_system_noise and _is_explorer_system_noise(d, cat):
            continue
        d["category"] = cat
        d["category_key"] = LABEL_TO_KEY.get(cat, "user_activity")
        d["sub_artifact"] = sub
        d["logical_path"] = to_logical_path(d.get("path") or "")
        d["is_bookmarked"] = str(d["id"]) in b_ids
        result.append(d)
    return result, b_ids


@router.get("/artifacts/tree")
def get_artifacts_tree(
    case_id: str,
    hide_system_noise: bool = False,
    evidence_id: str | None = None,
) -> dict[str, Any]:
    from backend.core.taxonomy import CANONICAL_CATEGORIES, LABEL_TO_KEY

    db_path = _get_case_db_path(case_id)
    ev_filter = _normalize_evidence_filter(evidence_id)

    if not hide_system_noise:
        with get_case_db(db_path) as conn:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(artifacts)").fetchall()}
            if "artifact_id" in cols:
                where_sql = "WHERE evidence_id = ?" if ev_filter else ""
                params = [ev_filter] if ev_filter else []
                grp_rows = conn.execute(
                    f"""
                    SELECT COALESCE(artifact_id, '') AS artifact_id, source_module, artifact_type,
                           COALESCE(os_family, '') AS os_family, LOWER(COALESCE(severity, 'info')) AS sev,
                           COUNT(*) AS cnt
                    FROM artifacts {where_sql}
                    GROUP BY artifact_id, source_module, artifact_type, os_family, sev
                    """,
                    params,
                ).fetchall()
                b_ids = {
                    str(r["target_id"])
                    for r in conn.execute("SELECT target_id FROM bookmarks WHERE target_type = 'artifact'").fetchall()
                }
                if ev_filter and b_ids:
                    ph = ",".join("?" for _ in b_ids)
                    bookmarked = conn.execute(
                        f"SELECT COUNT(*) FROM artifacts WHERE evidence_id = ? AND CAST(id AS TEXT) IN ({ph})",
                        [ev_filter, *b_ids],
                    ).fetchone()[0]
                else:
                    bookmarked = len(b_ids)

                cat_map: dict[str, dict[str, Any]] = {
                    c["label"]: {"key": c["key"], "name": c["label"], "count": 0, "subtypes": {}}
                    for c in CANONICAL_CATEGORIES
                }
                total = 0
                high_sev = 0
                for gr in grp_rows:
                    cnt = int(gr["cnt"])
                    total += cnt
                    if gr["sev"] in ("high", "critical", "medium"):
                        high_sev += cnt
                    cat, sub = _resolve_cat_sub_fast(
                        gr["artifact_id"], gr["source_module"] or "", gr["artifact_type"] or "",
                        gr["os_family"] or "any", "", "",
                    )
                    c = cat_map.setdefault(cat, {"key": LABEL_TO_KEY.get(cat, "user_activity"), "name": cat, "count": 0, "subtypes": {}})
                    c["count"] += cnt
                    c["subtypes"][sub] = c["subtypes"].get(sub, 0) + cnt

                categories = [
                    {
                        "key": c["key"],
                        "name": c["name"],
                        "count": c["count"],
                        "subtypes": [
                            {"name": k, "key": k, "count": v}
                            for k, v in sorted(c["subtypes"].items(), key=lambda kv: (-kv[1], kv[0]))
                        ],
                    }
                    for c in cat_map.values()
                ]
                return {
                    "total": total,
                    "quick_filters": {"bookmarked": bookmarked, "high_severity": high_sev},
                    "categories": categories,
                }

    items, _b_ids = _load_classified_artifacts(db_path, hide_system_noise=hide_system_noise, evidence_id=ev_filter)
    bookmarked = sum(1 for it in items if it["is_bookmarked"])
    high_sev = sum(1 for it in items if (it.get("severity") or "").lower() in ("high", "critical", "medium"))

    cat_map = {
        c["label"]: {"key": c["key"], "name": c["label"], "count": 0, "subtypes": {}}
        for c in CANONICAL_CATEGORIES
    }
    for it in items:
        c = cat_map.setdefault(it["category"], {"key": it["category_key"], "name": it["category"], "count": 0, "subtypes": {}})
        c["count"] += 1
        sub = it["sub_artifact"]
        c["subtypes"][sub] = c["subtypes"].get(sub, 0) + 1

    categories = []
    for c in cat_map.values():
        subs = [{"name": k, "key": k, "count": v} for k, v in sorted(c["subtypes"].items(), key=lambda kv: (-kv[1], kv[0]))]
        categories.append({"key": c["key"], "name": c["name"], "count": c["count"], "subtypes": subs})

    return {
        "total": len(items),
        "quick_filters": {"bookmarked": bookmarked, "high_severity": high_sev},
        "categories": categories,
    }


@router.get("/artifacts/export-csv")
def export_artifacts_csv(
    case_id: str,
    category: str | None = None,
    artifact_type: str | None = None,
    q: str | None = None,
    severity: str | None = None,
    hide_system_noise: bool = False,
    evidence_id: str | None = None,
):
    import csv
    import io
    from fastapi.responses import StreamingResponse

    res = query_artifacts(
        case_id=case_id,
        q=q,
        category=category,
        artifact_type=artifact_type,
        severity=severity,
        hide_system_noise=hide_system_noise,
        evidence_id=evidence_id,
        sort_by="timestamp",
        sort_dir="desc",
        page=1,
        limit=50000,
        page_size=None,
    )
    buf = io.StringIO()
    buf.write("﻿")
    writer = csv.writer(buf)
    from backend.core.report_analytics import to_madrid_time
    writer.writerow(["id", "timestamp_utc", "timestamp_madrid", "category", "artifact_type", "module", "severity", "logical_path", "summary", "is_bookmarked"])
    for it in res["items"]:
        mad_ts, _d, _u = to_madrid_time(it["timestamp_utc"])
        writer.writerow([
            it["id"],
            it["timestamp_utc"],
            mad_ts,
            it["category"],
            it["artifact_type"],
            it["module"],
            it["severity"],
            it["logical_path"],
            it["summary"],
            it["is_bookmarked"],
        ])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="PRAETOR_artefactos_{case_id}.csv"'},
    )


@router.get("/artifacts")
def query_artifacts(
    case_id: str,
    q: str | None = None,
    category: str | None = None,
    artifact_type: str | None = None,
    module: str | None = None,
    severity: str | None = None,
    bookmarked_only: bool = False,
    high_severity_only: bool = False,
    hide_system_noise: bool = False,
    evidence_id: str | None = None,
    sort_by: str = Query("timestamp"),
    sort_dir: str = Query("desc"),
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=50000),
    page_size: int | None = Query(None, ge=1, le=50000),
) -> dict[str, Any]:
    from backend.core.taxonomy import to_logical_path

    db_path = _get_case_db_path(case_id)
    eff_limit = page_size or limit
    ev_filter = _normalize_evidence_filter(evidence_id)

    # Fast-path SQL directo cuando no hay filtros que requieran clasificación en Python
    if not category and not artifact_type and not bookmarked_only and not hide_system_noise and not (q and q.strip()):
        clauses: list[str] = []
        params: list[Any] = []
        if ev_filter:
            clauses.append("evidence_id = ?")
            params.append(ev_filter)
        if module:
            clauses.append("source_module = ?")
            params.append(module)
        if severity and severity.upper() != "ALL":
            clauses.append("UPPER(COALESCE(severity, 'info')) = ?")
            params.append(severity.upper())
        if high_severity_only:
            clauses.append("LOWER(COALESCE(severity, 'info')) IN ('high', 'critical', 'medium')")
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        order_col = {
            "module": "source_module",
            "severity": "severity",
            "artifact_type": "artifact_type",
        }.get(sort_by, "timestamp_utc")
        order_dir = "ASC" if sort_dir.lower() == "asc" else "DESC"
        off = (page - 1) * eff_limit

        with get_case_db(db_path) as conn:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(artifacts)").fetchall()}
            sel_aid = "artifact_id" if "artifact_id" in cols else "'' AS artifact_id"
            sel_osf = "os_family" if "os_family" in cols else "'' AS os_family"
            total = int(conn.execute(f"SELECT COUNT(*) FROM artifacts {where_sql}", params).fetchone()[0])
            rows = conn.execute(
                f"""
                SELECT id, evidence_id, artifact_type, source_module, timestamp_utc,
                       path, name, user, host, summary, severity, {sel_aid}, {sel_osf}
                FROM artifacts {where_sql}
                ORDER BY {order_col} {order_dir}, id {order_dir}
                LIMIT ? OFFSET ?
                """,
                [*params, eff_limit, off],
            ).fetchall()
            b_ids = {
                str(r["target_id"])
                for r in conn.execute("SELECT target_id FROM bookmarks WHERE target_type = 'artifact'").fetchall()
            }

        items_out = []
        for r in rows:
            cat, sub = _resolve_cat_sub_fast(
                r["artifact_id"] or "",
                r["source_module"] or "",
                r["artifact_type"] or "",
                r["os_family"] or "any",
                r["path"] or "",
                r["summary"] or "",
            )
            lpath = to_logical_path(r["path"] or "")
            items_out.append(
                {
                    "id": r["id"],
                    "evidence_id": r["evidence_id"],
                    "timestamp_utc": r["timestamp_utc"] or "",
                    "module": r["source_module"] or "",
                    "source_module": r["source_module"] or "",
                    "category": cat,
                    "artifact_type": sub,
                    "raw_artifact_type": r["artifact_type"] or "",
                    "severity": r["severity"] or "info",
                    "logical_path": lpath,
                    "path": lpath,
                    "name": r["name"] or "",
                    "user": r["user"] or "",
                    "summary": r["summary"] or "",
                    "is_bookmarked": str(r["id"]) in b_ids,
                }
            )
        return {"total": total, "page": page, "limit": eff_limit, "page_size": eff_limit, "items": items_out}

    items, _b_ids = _load_classified_artifacts(db_path, q=q, hide_system_noise=hide_system_noise, evidence_id=ev_filter)

    filtered: list[dict[str, Any]] = []
    for it in items:
        if category and it["category"] != category and it["category_key"] != category:
            continue
        if artifact_type and it["sub_artifact"] != artifact_type and it.get("artifact_type") != artifact_type:
            continue
        if module and (it.get("source_module") or "") != module:
            continue
        if severity and severity.upper() != "ALL" and (it.get("severity") or "info").upper() != severity.upper():
            continue
        if bookmarked_only and not it["is_bookmarked"]:
            continue
        if high_severity_only and (it.get("severity") or "").lower() not in ("high", "critical", "medium"):
            continue
        filtered.append(
            {
                "id": it["id"],
                "evidence_id": it.get("evidence_id"),
                "timestamp_utc": it.get("timestamp_utc") or "",
                "module": it.get("source_module") or "",
                "source_module": it.get("source_module") or "",
                "category": it["category"],
                "artifact_type": it["sub_artifact"],
                "raw_artifact_type": it.get("artifact_type") or "",
                "severity": it.get("severity") or "info",
                "logical_path": it["logical_path"],
                "path": it["logical_path"],
                "name": it.get("name") or "",
                "user": it.get("user") or "",
                "summary": it.get("summary") or "",
                "is_bookmarked": it["is_bookmarked"],
            }
        )

    reverse = sort_dir.lower() != "asc"
    if sort_by == "module":
        filtered.sort(key=lambda x: (x["module"].lower(), x["id"]), reverse=reverse)
    elif sort_by == "severity":
        filtered.sort(key=lambda x: (x["severity"].lower(), x["id"]), reverse=reverse)
    elif sort_by == "artifact_type":
        filtered.sort(key=lambda x: (x["artifact_type"].lower(), x["id"]), reverse=reverse)
    else:
        filtered.sort(key=lambda x: (x["timestamp_utc"] or "", x["id"]), reverse=reverse)

    total = len(filtered)
    off = (page - 1) * eff_limit
    return {"total": total, "page": page, "limit": eff_limit, "page_size": eff_limit, "items": filtered[off : off + eff_limit]}


@router.get("/artifacts/{artifact_id}")
def get_artifact_detail(case_id: str, artifact_id: int) -> dict[str, Any]:
    import json
    import re
    from backend.core.report_analytics import to_madrid_time
    from backend.core.taxonomy import classify_subartifact, to_logical_path

    db_path = _get_case_db_path(case_id)
    with get_case_db(db_path) as conn:
        row = conn.execute("SELECT * FROM artifacts WHERE id = ?", (artifact_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Artefacto no encontrado")
        meta_row = conn.execute("SELECT value FROM case_metadata WHERE key = 'target_os'").fetchone()
        target_os = meta_row["value"] if meta_row else "any"
        bm = conn.execute("SELECT id FROM bookmarks WHERE target_type = 'artifact' AND target_id = ?", (str(artifact_id),)).fetchone()

    d = dict(row)
    cat, sub = classify_subartifact(
        d.get("source_module") or "",
        d.get("artifact_type") or "",
        target_os=target_os,
        raw_source=f"{d.get('path') or ''} {d.get('summary') or ''} {d.get('raw_json') or ''}",
    )
    mad_ts, _day, utc_ts = to_madrid_time(d.get("timestamp_utc"))

    fields: list[dict[str, str]] = []
    raw_obj: dict[str, Any] = {}
    try:
        raw_obj = json.loads(d.get("raw_json") or "{}")
    except Exception:
        raw_obj = {}

    if isinstance(raw_obj, dict) and raw_obj:
        for k, v in raw_obj.items():
            if k in ("raw_headers", "report_category") or v in (None, "", [], {}):
                continue
            fields.append({"key": str(k), "value": json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else str(v)})
    elif d.get("summary"):
        # Parsear formato [Tag] Campo1: Valor1 | Campo2: Valor2
        s_clean = re.sub(r"^\[[^\]]+\]\s*", "", d["summary"])
        for part in s_clean.split(" | "):
            if ":" in part:
                k, v = part.split(":", 1)
                fields.append({"key": k.strip(), "value": v.strip()})

    is_email = (d.get("artifact_type") == "email_message" or d.get("source_module") == "email_parser")
    return {
        "id": d["id"],
        "timestamp_utc": utc_ts if utc_ts != "N/D" else (d.get("timestamp_utc") or "N/D"),
        "timestamp_madrid": mad_ts,
        "module": d.get("source_module") or "",
        "category": cat,
        "artifact_type": sub,
        "severity": d.get("severity") or "info",
        "logical_path": to_logical_path(d.get("path") or ""),
        "is_bookmarked": bm is not None,
        "fields": fields,
        "raw_content": d.get("raw_json") or d.get("summary") or "",
        "email_id": d["id"] if is_email else None,
    }


def _parse_valid_utc(ts_str: str | None):
    from datetime import datetime, timezone
    s = (ts_str or "").strip()
    if not s or s.lower() in ("none", "null", "n/d", "fecha desconocida", "2026-01-01t00:00:00z"):
        return None
    if s.startswith(("1970-01-01", "2001-01-01")):
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _format_delta(seconds: int) -> str:
    if seconds == 0:
        return "ANCLA (00:00:00)"
    sign = "-" if seconds < 0 else "+"
    rem = abs(seconds)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    return f"{sign}{h:02d}:{m:02d}:{s:02d}"


def _filter_timeline_items(
    db_path: Path,
    q: str | None = None,
    category: str | None = None,
    artifact_type: str | None = None,
    severity: str | None = None,
    hide_system_noise: bool = False,
    bookmarked_only: bool = False,
    start_dt: Any = None,
    end_dt: Any = None,
    evidence_id: str | None = None,
) -> list[dict[str, Any]]:
    from backend.core.report_analytics import to_madrid_time

    items, _b_ids = _load_classified_artifacts(db_path, q=q, hide_system_noise=hide_system_noise, evidence_id=evidence_id)
    out: list[dict[str, Any]] = []
    for it in items:
        if hide_system_noise and it["sub_artifact"] == "FSEvents":
            continue
        if category and it["category"] != category and it["category_key"] != category:
            continue
        if artifact_type and it["sub_artifact"] != artifact_type and it.get("artifact_type") != artifact_type:
            continue
        if severity and severity.upper() != "ALL" and (it.get("severity") or "info").upper() != severity.upper():
            continue
        if bookmarked_only and not it["is_bookmarked"]:
            continue
        dt = _parse_valid_utc(it.get("timestamp_utc"))
        if dt is None:
            continue
        if start_dt is not None and dt < start_dt:
            continue
        if end_dt is not None and dt > end_dt:
            continue
        mad_ts, _day, utc_ts = to_madrid_time(it.get("timestamp_utc"))
        out.append({
            "id": it["id"],
            "dt": dt,
            "timestamp_utc": utc_ts if utc_ts != "N/D" else dt.isoformat(),
            "timestamp_iso": dt.isoformat(),
            "timestamp_madrid": mad_ts,
            "category": it["category"],
            "artifact_type": it["sub_artifact"],
            "module": it.get("source_module") or "",
            "severity": it.get("severity") or "info",
            "logical_path": it["logical_path"],
            "summary": it.get("summary") or "",
            "is_bookmarked": it["is_bookmarked"],
        })
    return out


@router.get("/timeline/density")
def get_timeline_density(
    case_id: str,
    start_utc: str | None = None,
    end_utc: str | None = None,
    category: str | None = None,
    severity: str | None = None,
    hide_system_noise: bool = True,
    bookmarked_only: bool = False,
    q: str | None = None,
    evidence_id: str | None = None,
) -> dict[str, Any]:
    from datetime import timedelta

    db_path = _get_case_db_path(case_id)
    s_dt = _parse_valid_utc(start_utc) if start_utc else None
    e_dt = _parse_valid_utc(end_utc) if end_utc else None

    ev_filter = _normalize_evidence_filter(evidence_id)
    if not category and not bookmarked_only and not (q and q.strip()):
        clauses = [
            "timestamp_utc IS NOT NULL",
            "timestamp_utc != ''",
            "timestamp_utc NOT IN ('N/D', 'NULL')",
            "timestamp_utc NOT LIKE '1970-01-01%'",
            "timestamp_utc NOT LIKE '2001-01-01%'",
        ]
        params: list[Any] = []
        if ev_filter:
            clauses.append("evidence_id = ?")
            params.append(ev_filter)
        if severity and severity.upper() != "ALL":
            clauses.append("UPPER(COALESCE(severity, 'info')) = ?")
            params.append(severity.upper())
        if hide_system_noise:
            clauses.append("COALESCE(artifact_id, '') NOT IN ('macos_fsevents', 'macos_spotlight', 'win_mft', 'win_usn')")
        if start_utc:
            clauses.append("timestamp_utc >= ?")
            params.append(start_utc)
        if end_utc:
            clauses.append("timestamp_utc <= ?")
            params.append(end_utc)
        where_sql = "WHERE " + " AND ".join(clauses)
        with get_case_db(db_path) as conn:
            mm = conn.execute(f"SELECT MIN(timestamp_utc) AS mn, MAX(timestamp_utc) AS mx, COUNT(*) AS cnt FROM artifacts {where_sql}", params).fetchone()
            if not mm or not mm["cnt"]:
                return {"granularity": "day", "min_utc": "", "max_utc": "", "total_events": 0, "buckets": []}
            min_dt = _parse_valid_utc(mm["mn"])
            max_dt = _parse_valid_utc(mm["mx"])
            if not min_dt or not max_dt:
                return {"granularity": "day", "min_utc": "", "max_utc": "", "total_events": 0, "buckets": []}
            span_hours = (max_dt - min_dt).total_seconds() / 3600.0
            if span_hours <= 2.0:
                gran, key_len = "minute", 16
            elif span_hours <= 48.0:
                gran, key_len = "hour", 13
            else:
                gran, key_len = "day", 10
            grp_rows = conn.execute(
                f"""
                SELECT substr(timestamp_utc, 1, {key_len}) AS bkey,
                       COUNT(*) AS cnt,
                       SUM(CASE WHEN LOWER(COALESCE(severity, 'info')) IN ('high', 'critical', 'medium') THEN 1 ELSE 0 END) AS hcnt
                FROM artifacts {where_sql}
                GROUP BY bkey
                ORDER BY bkey ASC
                """,
                params,
            ).fetchall()
        buckets_fast = []
        for gr in grp_rows:
            bk = str(gr["bkey"] or "")
            if len(bk) == 10:
                s_iso, e_iso = f"{bk}T00:00:00+00:00", f"{bk}T23:59:59+00:00"
            elif len(bk) == 13:
                s_iso, e_iso = f"{bk}:00:00+00:00", f"{bk}:59:59+00:00"
            else:
                s_iso, e_iso = f"{bk}:00+00:00", f"{bk}:59+00:00"
            buckets_fast.append({
                "bucket": bk,
                "start_utc": s_iso,
                "end_utc": e_iso,
                "count": int(gr["cnt"]),
                "high_count": int(gr["hcnt"] or 0),
            })
        return {
            "granularity": gran,
            "min_utc": min_dt.isoformat(),
            "max_utc": max_dt.isoformat(),
            "total_events": int(mm["cnt"]),
            "buckets": buckets_fast,
        }

    events = _filter_timeline_items(
        db_path,
        q=q,
        category=category,
        severity=severity,
        hide_system_noise=hide_system_noise,
        bookmarked_only=bookmarked_only,
        start_dt=s_dt,
        end_dt=e_dt,
        evidence_id=evidence_id,
    )
    if not events:
        return {"granularity": "day", "min_utc": "", "max_utc": "", "total_events": 0, "buckets": []}

    min_dt = min(e["dt"] for e in events)
    max_dt = max(e["dt"] for e in events)
    span_hours = (max_dt - min_dt).total_seconds() / 3600.0

    if span_hours <= 2.0:
        gran = "minute"
    elif span_hours <= 48.0:
        gran = "hour"
    else:
        gran = "day"

    buckets_map: dict[str, dict[str, Any]] = {}
    for e in events:
        dt = e["dt"]
        if gran == "minute":
            key = dt.strftime("%Y-%m-%d %H:%M")
            b_start = dt.replace(second=0, microsecond=0)
            b_end = b_start + timedelta(minutes=1)
        elif gran == "hour":
            key = dt.strftime("%Y-%m-%d %H:00")
            b_start = dt.replace(minute=0, second=0, microsecond=0)
            b_end = b_start + timedelta(hours=1)
        else:
            key = dt.strftime("%Y-%m-%d")
            b_start = dt.replace(hour=0, minute=0, second=0, microsecond=0)
            b_end = b_start + timedelta(days=1)

        b = buckets_map.setdefault(
            key,
            {"bucket": key, "start_utc": b_start.isoformat(), "end_utc": b_end.isoformat(), "count": 0, "high_count": 0},
        )
        b["count"] += 1
        if e["severity"].lower() in ("high", "critical", "medium"):
            b["high_count"] += 1

    buckets = [buckets_map[k] for k in sorted(buckets_map.keys())]
    return {
        "granularity": gran,
        "min_utc": min_dt.isoformat(),
        "max_utc": max_dt.isoformat(),
        "total_events": len(events),
        "buckets": buckets,
    }


@router.get("/timeline/export-csv")
def export_timeline_csv(
    case_id: str,
    start_utc: str | None = None,
    end_utc: str | None = None,
    anchor_id: int | None = None,
    anchor_utc: str | None = None,
    window_minutes: int = 10,
    category: str | None = None,
    artifact_type: str | None = None,
    severity: str | None = None,
    hide_system_noise: bool = True,
    bookmarked_only: bool = False,
    q: str | None = None,
    evidence_id: str | None = None,
):
    import csv
    import io
    from fastapi.responses import StreamingResponse

    res = query_timeline(
        case_id=case_id,
        start_utc=start_utc,
        end_utc=end_utc,
        anchor_id=anchor_id,
        anchor_utc=anchor_utc,
        window_minutes=window_minutes,
        category=category,
        artifact_type=artifact_type,
        severity=severity,
        hide_system_noise=hide_system_noise,
        bookmarked_only=bookmarked_only,
        q=q,
        sort_dir='asc',
        page=1,
        limit=50000,
        page_size=None,
    )
    buf = io.StringIO()
    buf.write("\ufeff")
    writer = csv.writer(buf)
    writer.writerow(["id", "timestamp_utc", "timestamp_madrid", "delta_label", "category", "artifact_type", "module", "severity", "logical_path", "summary", "is_bookmarked"])
    for it in res["items"]:
        writer.writerow([
            it["id"],
            it["timestamp_utc"],
            it["timestamp_madrid"],
            it.get("delta_label") or "",
            it["category"],
            it["artifact_type"],
            it["module"],
            it["severity"],
            it["logical_path"],
            it["summary"],
            it["is_bookmarked"],
        ])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="PRAETOR_timeline_{case_id}.csv"'},
    )


@router.get("/timeline")
def query_timeline(
    case_id: str,
    start_utc: str | None = None,
    end_utc: str | None = None,
    anchor_id: int | None = None,
    anchor_utc: str | None = None,
    window_minutes: int = Query(10, ge=1, le=10080),
    category: str | None = None,
    artifact_type: str | None = None,
    severity: str | None = None,
    hide_system_noise: bool = True,
    bookmarked_only: bool = False,
    q: str | None = None,
    evidence_id: str | None = None,
    sort_dir: str = Query("asc"),
    page: int = Query(1, ge=1),
    limit: int = Query(100, ge=1, le=50000),
    page_size: int | None = Query(None, ge=1, le=50000),
) -> dict[str, Any]:
    from datetime import timedelta
    from backend.core.report_analytics import to_madrid_time
    from backend.core.taxonomy import classify_subartifact, to_logical_path

    db_path = _get_case_db_path(case_id)
    eff_limit = page_size or limit
    s_dt = _parse_valid_utc(start_utc) if start_utc else None
    e_dt = _parse_valid_utc(end_utc) if end_utc else None

    anchor_obj: dict[str, Any] | None = None
    anchor_dt = _parse_valid_utc(anchor_utc) if anchor_utc else None

    if anchor_id is not None:
        with get_case_db(db_path) as conn:
            arow = conn.execute("SELECT * FROM artifacts WHERE id = ?", (anchor_id,)).fetchone()
            meta_row = conn.execute("SELECT value FROM case_metadata WHERE key = 'target_os'").fetchone()
            target_os = meta_row["value"] if meta_row else "any"
        if arow:
            ad = dict(arow)
            anchor_dt = _parse_valid_utc(ad.get("timestamp_utc"))
            acat, asub = classify_subartifact(
                ad.get("source_module") or "",
                ad.get("artifact_type") or "",
                target_os=target_os,
                raw_source=f"{ad.get('path') or ''} {ad.get('summary') or ''} {ad.get('raw_json') or ''}",
            )
            amad, _d, autc = to_madrid_time(ad.get("timestamp_utc"))
            anchor_obj = {
                "id": ad["id"],
                "timestamp_utc": autc,
                "timestamp_madrid": amad,
                "category": acat,
                "artifact_type": asub,
                "logical_path": to_logical_path(ad.get("path") or ""),
                "summary": ad.get("summary") or "",
            }

    if anchor_dt is not None:
        s_dt = anchor_dt - timedelta(minutes=window_minutes)
        e_dt = anchor_dt + timedelta(minutes=window_minutes)

    ev_filter = _normalize_evidence_filter(evidence_id)
    if not category and not artifact_type and not bookmarked_only and not (q and q.strip()):
        from backend.core.report_analytics import to_madrid_time
        from backend.core.taxonomy import to_logical_path

        clauses = [
            "timestamp_utc IS NOT NULL",
            "timestamp_utc != ''",
            "timestamp_utc NOT IN ('N/D', 'NULL')",
            "timestamp_utc NOT LIKE '1970-01-01%'",
            "timestamp_utc NOT LIKE '2001-01-01%'",
        ]
        params = []
        if ev_filter:
            clauses.append("evidence_id = ?")
            params.append(ev_filter)
        if severity and severity.upper() != "ALL":
            clauses.append("UPPER(COALESCE(severity, 'info')) = ?")
            params.append(severity.upper())
        if hide_system_noise:
            clauses.append("COALESCE(artifact_id, '') NOT IN ('macos_fsevents', 'macos_spotlight', 'win_mft', 'win_usn')")
        if anchor_dt is not None:
            w_start = (anchor_dt - timedelta(minutes=window_minutes)).isoformat()
            w_end = (anchor_dt + timedelta(minutes=window_minutes)).isoformat()
            clauses.append("timestamp_utc >= ?")
            params.append(w_start)
            clauses.append("timestamp_utc <= ?")
            params.append(w_end)
        else:
            if start_utc:
                clauses.append("timestamp_utc >= ?")
                params.append(start_utc)
            if end_utc:
                clauses.append("timestamp_utc <= ?")
                params.append(end_utc)

        where_sql = "WHERE " + " AND ".join(clauses)
        order_dir = "DESC" if sort_dir.lower() == "desc" else "ASC"
        off = (page - 1) * eff_limit

        with get_case_db(db_path) as conn:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(artifacts)").fetchall()}
            sel_aid = "artifact_id" if "artifact_id" in cols else "'' AS artifact_id"
            sel_osf = "os_family" if "os_family" in cols else "'' AS os_family"
            total_tl = int(conn.execute(f"SELECT COUNT(*) FROM artifacts {where_sql}", params).fetchone()[0])
            rows_tl = conn.execute(
                f"""
                SELECT id, evidence_id, artifact_type, source_module, timestamp_utc,
                       path, summary, severity, {sel_aid}, {sel_osf}
                FROM artifacts {where_sql}
                ORDER BY timestamp_utc {order_dir}, id {order_dir}
                LIMIT ? OFFSET ?
                """,
                [*params, eff_limit, off],
            ).fetchall()
            b_ids = {
                str(r["target_id"])
                for r in conn.execute("SELECT target_id FROM bookmarks WHERE target_type = 'artifact'").fetchall()
            }

        items_tl = []
        for r in rows_tl:
            cat, sub = _resolve_cat_sub_fast(
                r["artifact_id"] or "",
                r["source_module"] or "",
                r["artifact_type"] or "",
                r["os_family"] or "any",
                r["path"] or "",
                r["summary"] or "",
            )
            mad_ts, _d, utc_ts = to_madrid_time(r["timestamp_utc"])
            delta_s = None
            delta_lbl = ""
            is_anc = (anchor_id is not None and r["id"] == anchor_id)
            if anchor_dt is not None:
                rdt = _parse_valid_utc(r["timestamp_utc"])
                if rdt:
                    delta_s = int((rdt - anchor_dt).total_seconds())
                    delta_lbl = "ANCLA (00:00:00)" if is_anc else _format_delta(delta_s)
            items_tl.append({
                "id": r["id"],
                "timestamp_utc": utc_ts if utc_ts != "N/D" else (r["timestamp_utc"] or ""),
                "timestamp_iso": r["timestamp_utc"] or "",
                "timestamp_madrid": mad_ts,
                "category": cat,
                "artifact_type": sub,
                "module": r["source_module"] or "",
                "severity": r["severity"] or "info",
                "logical_path": to_logical_path(r["path"] or ""),
                "summary": r["summary"] or "",
                "is_bookmarked": str(r["id"]) in b_ids,
                "delta_seconds": delta_s,
                "delta_label": delta_lbl,
                "is_anchor": is_anc,
            })
        return {"total": total_tl, "page": page, "limit": eff_limit, "anchor": anchor_obj, "items": items_tl}

    events = _filter_timeline_items(
        db_path,
        q=q,
        category=category,
        artifact_type=artifact_type,
        severity=severity,
        hide_system_noise=hide_system_noise,
        bookmarked_only=bookmarked_only,
        start_dt=s_dt,
        end_dt=e_dt,
        evidence_id=evidence_id,
    )

    events.sort(key=lambda x: (x["dt"], x["id"]), reverse=(sort_dir.lower() == "desc"))

    formatted: list[dict[str, Any]] = []
    for ev in events:
        delta_sec: int | None = None
        delta_lbl = ""
        is_anc = False
        if anchor_dt is not None:
            delta_sec = int((ev["dt"] - anchor_dt).total_seconds())
            is_anc = (anchor_id is not None and ev["id"] == anchor_id)
            delta_lbl = "ANCLA (00:00:00)" if is_anc else _format_delta(delta_sec)

        formatted.append({
            "id": ev["id"],
            "timestamp_utc": ev["timestamp_utc"],
            "timestamp_iso": ev["timestamp_iso"],
            "timestamp_madrid": ev["timestamp_madrid"],
            "delta_seconds": delta_sec,
            "delta_label": delta_lbl,
            "is_anchor": is_anc,
            "category": ev["category"],
            "artifact_type": ev["artifact_type"],
            "module": ev["module"],
            "severity": ev["severity"],
            "logical_path": ev["logical_path"],
            "summary": ev["summary"],
            "is_bookmarked": ev["is_bookmarked"],
        })

    total = len(formatted)
    off = (page - 1) * eff_limit
    return {
        "total": total,
        "page": page,
        "limit": eff_limit,
        "anchor": anchor_obj,
        "start_utc": s_dt.isoformat() if s_dt else "",
        "end_utc": e_dt.isoformat() if e_dt else "",
        "items": formatted[off : off + eff_limit],
    }


@router.get("/alerts")
def query_alerts(
    case_id: str,
    severity: str | None = None,
    category: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
) -> dict[str, Any]:
    db_path = _get_case_db_path(case_id)
    where: list[str] = []
    params: list[Any] = []
    if severity:
        where.append("severity = ?")
        params.append(severity)
    if category:
        where.append("category = ?")
        params.append(category)

    where_sql = ("WHERE " + " AND ".join(where)) if where else ""
    offset = (page - 1) * page_size

    with get_case_db(db_path) as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM alerts {where_sql}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM alerts {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
            [*params, page_size, offset],
        ).fetchall()

    return {"total": total, "page": page, "page_size": page_size, "items": [dict(r) for r in rows]}


@router.get("/bookmarks")
def list_bookmarks(case_id: str) -> list[dict[str, Any]]:
    db_path = _get_case_db_path(case_id)
    with get_case_db(db_path) as conn:
        rows = conn.execute("SELECT * FROM bookmarks ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]


@router.post("/bookmarks", status_code=201)
def create_bookmark(case_id: str, payload: BookmarkCreate) -> dict[str, Any]:
    db_path = _get_case_db_path(case_id)
    now = utc_now_iso()
    with get_case_db(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO bookmarks (target_type, target_id, title, notes, tags, examiner, created_at_utc)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (payload.target_type, payload.target_id, payload.title, payload.notes, payload.tags, payload.examiner, now),
        )
        row = conn.execute("SELECT * FROM bookmarks WHERE id = ?", (cur.lastrowid,)).fetchone()

    log_audit_event(
        case_db_path=db_path,
        actor=payload.examiner,
        action="bookmark_created",
        module="bookmarks",
        details={"bookmark_id": cur.lastrowid, "target_type": payload.target_type, "target_id": payload.target_id},
    )
    return dict(row)


@router.patch("/bookmarks/{bookmark_id}")
def update_bookmark(case_id: str, bookmark_id: int, payload: BookmarkUpdate) -> dict[str, Any]:
    db_path = _get_case_db_path(case_id)
    with get_case_db(db_path) as conn:
        existing = conn.execute("SELECT * FROM bookmarks WHERE id = ?", (bookmark_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Marcador no encontrado")
        title = payload.title if payload.title is not None else existing["title"]
        notes = payload.notes if payload.notes is not None else existing["notes"]
        tags = payload.tags if payload.tags is not None else existing["tags"]
        conn.execute(
            "UPDATE bookmarks SET title = ?, notes = ?, tags = ? WHERE id = ?",
            (title, notes, tags, bookmark_id),
        )
        row = conn.execute("SELECT * FROM bookmarks WHERE id = ?", (bookmark_id,)).fetchone()

    log_audit_event(
        case_db_path=db_path,
        actor=payload.examiner,
        action="bookmark_updated",
        module="bookmarks",
        details={"bookmark_id": bookmark_id},
    )
    return dict(row)


@router.delete("/bookmarks/{bookmark_id}", status_code=204)
def delete_bookmark(case_id: str, bookmark_id: int, examiner: str = "perito") -> None:
    db_path = _get_case_db_path(case_id)
    with get_case_db(db_path) as conn:
        existing = conn.execute("SELECT id FROM bookmarks WHERE id = ?", (bookmark_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Marcador no encontrado")
        conn.execute("DELETE FROM bookmarks WHERE id = ?", (bookmark_id,))

    log_audit_event(
        case_db_path=db_path,
        actor=examiner,
        action="bookmark_deleted",
        module="bookmarks",
        details={"bookmark_id": bookmark_id},
    )


@router.post("/search/rebuild-fts")
def rebuild_case_fts(case_id: str, actor: str = "perito") -> dict[str, Any]:
    db_path = _get_case_db_path(case_id)
    counts = rebuild_fts_indexes(db_path)
    log_audit_event(
        case_db_path=db_path,
        actor=actor,
        action="fts_rebuilt",
        module="search",
        details=counts,
    )
    return {"status": "rebuilt", **counts}


def _sanitize_fts_query(raw_q: str) -> str:
    """Convierte cualquier texto (rutas Windows, IPs:puerto, emails) en consulta FTS5 segura."""
    tokens = re.findall(r"[0-9A-Za-zÀ-ÿ_]+", (raw_q or "").strip())
    if not tokens:
        return ""
    return " ".join(f'"{t}"*' for t in tokens[:8])


@router.get("/search/global")
def global_case_search(
    case_id: str,
    q: str = Query(..., min_length=1),
    limit: int = Query(10, ge=1, le=50),
) -> dict[str, Any]:
    db_path = _get_case_db_path(case_id)
    raw_q = q.strip()
    fts_expr = _sanitize_fts_query(raw_q)
    like_expr = f"%{raw_q}%"

    artifacts_hits: list[dict[str, Any]] = []
    emails_hits: list[dict[str, Any]] = []
    timeline_hits: list[dict[str, Any]] = []
    bookmarks_hits: list[dict[str, Any]] = []
    evidences_hits: list[dict[str, Any]] = []

    with get_case_db(db_path) as conn:
        # 1. Artefactos y correos desde artifacts_fts (con fallback LIKE si no hay tokens alfanuméricos)
        if fts_expr:
            art_rows = conn.execute(
                """
                SELECT a.id, a.evidence_id, a.artifact_type, a.source_module, a.timestamp_utc, a.name, a.path, a.user, a.summary, a.severity
                FROM artifacts a
                JOIN artifacts_fts f ON f.rowid = a.id
                WHERE artifacts_fts MATCH ?
                ORDER BY a.timestamp_utc DESC, a.id DESC
                LIMIT ?
                """,
                (fts_expr, limit * 3),
            ).fetchall()
        else:
            art_rows = conn.execute(
                """
                SELECT id, evidence_id, artifact_type, source_module, timestamp_utc, name, path, user, summary, severity
                FROM artifacts
                WHERE name LIKE ? OR path LIKE ? OR summary LIKE ?
                ORDER BY timestamp_utc DESC, id DESC
                LIMIT ?
                """,
                (like_expr, like_expr, like_expr, limit * 3),
            ).fetchall()

        for r in art_rows:
            item = dict(r)
            is_mail = item["artifact_type"] == "email_message" or item["source_module"] == "email_parser"
            entry = {
                "id": item["id"],
                "kind": "email" if is_mail else "artifact",
                "title": item["name"] or item["artifact_type"],
                "subtitle": item["path"] or item["user"] or item["source_module"],
                "snippet": item["summary"] or item["path"] or "",
                "timestamp_utc": item["timestamp_utc"] or "",
                "severity": item["severity"],
                "evidence_id": item["evidence_id"] or "",
                "source_module": item["source_module"],
            }
            if is_mail and len(emails_hits) < limit:
                emails_hits.append(entry)
            elif not is_mail and len(artifacts_hits) < limit:
                artifacts_hits.append(entry)

        # 2. Timeline FTS5
        if fts_expr:
            tl_rows = conn.execute(
                """
                SELECT t.id, t.evidence_id, t.timestamp_utc, t.source, t.event_type, t.description, t.artifact_id
                FROM timeline_events t
                JOIN timeline_fts tf ON tf.rowid = t.id
                WHERE timeline_fts MATCH ?
                ORDER BY t.timestamp_utc DESC, t.id DESC
                LIMIT ?
                """,
                (fts_expr, limit),
            ).fetchall()
        else:
            tl_rows = conn.execute(
                """
                SELECT id, evidence_id, timestamp_utc, source, event_type, description, artifact_id
                FROM timeline_events
                WHERE description LIKE ? OR source LIKE ?
                ORDER BY timestamp_utc DESC, id DESC
                LIMIT ?
                """,
                (like_expr, like_expr, limit),
            ).fetchall()

        for r in tl_rows:
            item = dict(r)
            timeline_hits.append({
                "id": item["id"],
                "kind": "timeline",
                "title": f"[{item['source']}] {item['event_type']}",
                "subtitle": item["timestamp_utc"] or "",
                "snippet": item["description"] or "",
                "timestamp_utc": item["timestamp_utc"] or "",
                "artifact_id": item["artifact_id"],
                "evidence_id": item["evidence_id"] or "",
            })

        # 3. Marcadores (título, notas, tags)
        bm_rows = conn.execute(
            """
            SELECT id, target_type, target_id, title, notes, tags, examiner, created_at_utc
            FROM bookmarks
            WHERE title LIKE ? OR notes LIKE ? OR tags LIKE ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (like_expr, like_expr, like_expr, limit),
        ).fetchall()
        for r in bm_rows:
            item = dict(r)
            bookmarks_hits.append({
                "id": item["id"],
                "kind": "bookmark",
                "title": item["title"],
                "subtitle": item["tags"] or item["target_type"],
                "snippet": item["notes"] or f"{item['target_type']} #{item['target_id']}",
                "timestamp_utc": item["created_at_utc"] or "",
                "target_type": item["target_type"],
                "target_id": item["target_id"],
            })

        # 4. Evidencias (nombre, ruta, MD5, SHA-256)
        ev_rows = conn.execute(
            """
            SELECT evidence_id, name, source_path, evidence_type, md5, sha256, acquired_at_utc
            FROM evidences
            WHERE name LIKE ? OR source_path LIKE ? OR md5 LIKE ? OR sha256 LIKE ?
            ORDER BY acquired_at_utc ASC
            LIMIT ?
            """,
            (like_expr, like_expr, like_expr, like_expr, limit),
        ).fetchall()
        for r in ev_rows:
            item = dict(r)
            evidences_hits.append({
                "id": item["evidence_id"],
                "kind": "evidence",
                "title": f"{item['name']} ({item['evidence_type']})",
                "subtitle": item["source_path"],
                "snippet": f"SHA256: {item['sha256'] or 'N/A'} | MD5: {item['md5'] or 'N/A'}",
                "timestamp_utc": item["acquired_at_utc"] or "",
                "evidence_id": item["evidence_id"],
            })

    total_count = len(artifacts_hits) + len(emails_hits) + len(timeline_hits) + len(bookmarks_hits) + len(evidences_hits)
    return {
        "query": raw_q,
        "total_count": total_count,
        "groups": {
            "artifacts": artifacts_hits,
            "emails": emails_hits,
            "timeline": timeline_hits,
            "bookmarks": bookmarks_hits,
            "evidences": evidences_hits,
        },
    }
