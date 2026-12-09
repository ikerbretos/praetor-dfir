"""Endpoints REST de solo lectura para el Visor Forense de Correo Electrónico."""

import html as html_lib
import json
from pathlib import Path
import re
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import FileResponse

from backend.core.audit import log_audit_event, utc_now_iso
from backend.core.case_manager import CaseManager
from backend.core.database import get_case_db

router = APIRouter(prefix="/api/cases/{case_id}/emails", tags=["emails"])
case_manager = CaseManager()


def _get_case_db_path(case_id: str) -> Path:
    case = case_manager.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Caso no encontrado")
    return Path(case["db_path"])


def _sanitize_html_for_viewer(raw_html: str) -> str:
    if not raw_html:
        return ""
    s = re.sub(r"<(script|iframe|object|embed|applet|form)[^>]*>.*?</\1>", "", raw_html, flags=re.DOTALL | re.IGNORECASE)
    s = re.sub(r"<(script|iframe|object|embed|applet)[^>]*/?>", "", s, flags=re.IGNORECASE)
    s = re.sub(r"""\son\w+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)""", "", s, flags=re.IGNORECASE)
    s = re.sub(r"""(src\s*=\s*["'])https?://[^"']*(["'])""", r"\1about:blank\2", s, flags=re.IGNORECASE)
    return s


def _clean_snippet(raw_text: str) -> str:
    s = re.sub(r"<(head|script|style)[^>]*>.*?</\1>", " ", raw_text or "", flags=re.DOTALL | re.IGNORECASE)
    s = re.sub(r"<[^>]+>", " ", s)
    s = re.sub(r"\s+", " ", html_lib.unescape(s)).strip()
    return s[:120]


def _logical_path(p: str) -> str:
    norm = (p or "").replace("\\", "/")
    m = re.search(r"/extracted/[^/]+(/.*)$", norm, re.IGNORECASE)
    return m.group(1) if m else norm


def _resolve_folder(raw: dict[str, Any], path_str: str) -> str:
    fl = str(raw.get("folder") or "Inbox")
    if fl.lower() == "data" and ".mbox" in path_str.lower():
        for part in Path(path_str).parts:
            if part.lower().endswith(".mbox"):
                return part[:-5] or "Inbox"
    return fl


def _safe_raw(row: Any) -> dict[str, Any]:
    try:
        return json.loads(row["raw_json"] or "{}")
    except Exception:
        return {}


def _bookmarked_ids(conn: Any) -> set[str]:
    rows = conn.execute("SELECT target_id FROM bookmarks WHERE target_type = 'artifact'").fetchall()
    return {str(r["target_id"]) for r in rows}


@router.get("/folders")
def get_email_folders(case_id: str, evidence_id: str | None = None) -> dict[str, Any]:
    db_path = _get_case_db_path(case_id)
    ev = (evidence_id or "").strip()
    ev_clause = " AND evidence_id = ?" if (ev and ev.lower() != "all") else ""
    params = [ev] if ev_clause else []
    with get_case_db(db_path) as conn:
        rows = conn.execute(
            f"SELECT id, path, raw_json FROM artifacts WHERE (artifact_type = 'email_message' OR source_module = 'email_parser'){ev_clause}",
            params,
        ).fetchall()
        b_ids = _bookmarked_ids(conn)

    counts = {"all": len(rows), "deleted": 0, "attachments": 0, "spoofing": 0, "bookmarked": 0}
    clients: dict[str, dict[str, int]] = {}

    for r in rows:
        raw = _safe_raw(r)
        if raw.get("is_deleted"):
            counts["deleted"] += 1
        if len(raw.get("attachments") or []) > 0:
            counts["attachments"] += 1
        if raw.get("spoofing_alert"):
            counts["spoofing"] += 1
        if str(r["id"]) in b_ids:
            counts["bookmarked"] += 1

        cl = str(raw.get("client") or "EML")
        fl = _resolve_folder(raw, r["path"] if "path" in r.keys() else "")
        clients.setdefault(cl, {})
        clients[cl][fl] = clients[cl].get(fl, 0) + 1

    tree = [
        {
            "client": cl,
            "total": sum(fdict.values()),
            "folders": [{"name": fn, "count": cnt} for fn, cnt in sorted(fdict.items())],
        }
        for cl, fdict in sorted(clients.items())
    ]
    return {"tree": tree, "counts": counts}


@router.get("")
def list_emails(
    case_id: str,
    folder: str | None = None,
    client: str | None = None,
    filter: str = Query("all"),
    q: str | None = None,
    group_threads: bool = False,
    sort: str = Query("date_desc"),
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    evidence_id: str | None = None,
) -> dict[str, Any]:
    db_path = _get_case_db_path(case_id)
    where = ["(a.artifact_type = 'email_message' OR a.source_module = 'email_parser')"]
    params: list[Any] = []
    ev = (evidence_id or "").strip()
    if ev and ev.lower() != "all":
        where.append("a.evidence_id = ?")
        params.append(ev)

    if q and q.strip():
        where.append("a.id IN (SELECT rowid FROM artifacts_fts WHERE artifacts_fts MATCH ?)")
        params.append(q.strip())

    where_sql = "WHERE " + " AND ".join(where)
    with get_case_db(db_path) as conn:
        rows = conn.execute(f"SELECT a.* FROM artifacts a {where_sql}", params).fetchall()
        b_ids = _bookmarked_ids(conn)

    items: list[dict[str, Any]] = []
    for r in rows:
        raw = _safe_raw(r)
        cl = str(raw.get("client") or "EML")
        fl = _resolve_folder(raw, r["path"] if "path" in r.keys() else "")
        is_del = bool(raw.get("is_deleted"))
        is_spoof = bool(raw.get("spoofing_alert"))
        att_cnt = len(raw.get("attachments") or [])
        is_bm = str(r["id"]) in b_ids

        if client and cl.lower() != client.lower():
            continue
        if folder and fl.lower() != folder.lower():
            continue
        if filter == "deleted" and not is_del:
            continue
        if filter == "attachments" and att_cnt == 0:
            continue
        if filter == "spoofing" and not is_spoof:
            continue
        if filter == "bookmarked" and not is_bm:
            continue

        body_ex = str(raw.get("body_excerpt") or "")
        items.append(
            {
                "id": r["id"],
                "message_id": raw.get("message_id") or "",
                "in_reply_to": raw.get("in_reply_to") or "",
                "from": raw.get("from") or r["user"] or "",
                "to": raw.get("to") or "",
                "subject": raw.get("subject") or r["name"] or "(Sin asunto)",
                "date_utc": r["timestamp_utc"] or "",
                "folder": fl,
                "client": cl,
                "is_deleted": is_del,
                "spoofing_alert": is_spoof,
                "attachments_count": att_cnt,
                "is_bookmarked": is_bm,
                "snippet": _clean_snippet(body_ex),
            }
        )

    if sort == "date_asc":
        items.sort(key=lambda x: (x["date_utc"] or "", x["id"]))
    elif sort == "sender":
        items.sort(key=lambda x: (x["from"].lower(), x["date_utc"] or ""))
    else:
        items.sort(key=lambda x: (x["date_utc"] or "", x["id"]), reverse=True)

    if group_threads:
        seen_threads: set[str] = set()
        threaded: list[dict[str, Any]] = []
        for it in items:
            tkey = (it["in_reply_to"] or it["message_id"] or it["subject"]).strip().lower()
            if tkey and tkey in seen_threads:
                continue
            if tkey:
                seen_threads.add(tkey)
            threaded.append(it)
        items = threaded

    total = len(items)
    off = (page - 1) * limit
    return {"total": total, "page": page, "limit": limit, "items": items[off : off + limit]}


@router.get("/{email_id}")
def get_email_detail(case_id: str, email_id: int) -> dict[str, Any]:
    db_path = _get_case_db_path(case_id)
    with get_case_db(db_path) as conn:
        row = conn.execute("SELECT * FROM artifacts WHERE id = ?", (email_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Correo no encontrado")
        b_ids = _bookmarked_ids(conn)
        raw = _safe_raw(row)

        mid = raw.get("message_id") or ""
        in_rep = raw.get("in_reply_to") or ""
        thread_messages: list[dict[str, Any]] = []
        if mid or in_rep:
            all_mail = conn.execute(
                "SELECT id, timestamp_utc, user, name, raw_json FROM artifacts WHERE artifact_type = 'email_message' OR source_module = 'email_parser' LIMIT 500"
            ).fetchall()
            for m in all_mail:
                if m["id"] == email_id:
                    continue
                mr = _safe_raw(m)
                if (mid and mr.get("in_reply_to") == mid) or (in_rep and mr.get("message_id") == in_rep):
                    thread_messages.append(
                        {
                            "id": m["id"],
                            "from": mr.get("from") or m["user"] or "",
                            "subject": mr.get("subject") or m["name"] or "",
                            "date_utc": m["timestamp_utc"] or "",
                        }
                    )

    raw_headers = raw.get("raw_headers") or {}
    received_raw = raw_headers.get("Received", "")
    ip_chain = raw.get("ip_chain") or []
    received_hops = [
        {"hop": idx + 1, "ip": ip, "detail": str(received_raw)[:220]}
        for idx, ip in enumerate(ip_chain)
    ]

    attachments = [
        {
            "id": idx,
            "filename": a.get("filename") or f"adjunto_{idx}",
            "size_bytes": a.get("size_bytes") or 0,
            "mime_type": a.get("mime_type") or "application/octet-stream",
            "sha256": a.get("sha256") or "",
            "md5": a.get("md5") or "",
            "is_suspicious": bool(a.get("suspicious")),
            "is_mime_mismatch": bool(a.get("mime_mismatch")),
        }
        for idx, a in enumerate(raw.get("attachments") or [])
    ]

    body_text = str(raw.get("body_excerpt") or "")
    raw_html_body = str(raw.get("body_html") or "")
    body_html = (
        _sanitize_html_for_viewer(raw_html_body)
        if raw_html_body
        else _sanitize_html_for_viewer(f"<pre style='font-family:sans-serif;white-space:pre-wrap'>{html_lib.escape(body_text)}</pre>")
    )

    return {
        "id": row["id"],
        "from": raw.get("from") or row["user"] or "",
        "to": raw.get("to") or "",
        "cc": raw.get("cc") or "",
        "bcc": raw.get("bcc") or "",
        "reply_to": raw.get("reply_to") or "",
        "return_path": raw.get("return_path") or "",
        "subject": raw.get("subject") or row["name"] or "(Sin asunto)",
        "date_utc": row["timestamp_utc"] or "",
        "raw_date": raw.get("raw_date") or "",
        "message_id": mid,
        "in_reply_to": in_rep,
        "mailer": raw.get("mailer") or "",
        "source_path": _logical_path(row["path"] or ""),
        "folder": _resolve_folder(raw, row["path"] or ""),
        "client": raw.get("client") or "EML",
        "is_deleted": bool(raw.get("is_deleted")),
        "x_mozilla_status": raw.get("x_mozilla_status") or "",
        "spoofing_alert": bool(raw.get("spoofing_alert")),
        "spoof_reason": raw.get("spoof_reason") or "",
        "spf": raw.get("spf") or "none",
        "dkim": raw.get("dkim") or "none",
        "dmarc": raw.get("dmarc") or "none",
        "origin_ip": raw.get("origin_ip") or "N/D",
        "received_hops": received_hops,
        "headers_raw": raw_headers,
        "body_text": body_text,
        "body_html": body_html,
        "attachments": attachments,
        "thread_messages": thread_messages,
        "is_bookmarked": str(row["id"]) in b_ids,
    }


@router.get("/{email_id}/attachments/{attachment_id}")
def download_email_attachment(case_id: str, email_id: int, attachment_id: int, preview: int = 0) -> FileResponse:
    db_path = _get_case_db_path(case_id)
    with get_case_db(db_path) as conn:
        row = conn.execute("SELECT raw_json FROM artifacts WHERE id = ?", (email_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Correo no encontrado")
    raw = _safe_raw(row)
    atts = raw.get("attachments") or []
    if attachment_id < 0 or attachment_id >= len(atts):
        raise HTTPException(status_code=404, detail="Adjunto no encontrado")

    att = atts[attachment_id]
    base_dir = (db_path.parent / "artifacts" / "email_attachments").resolve()
    target = Path(att.get("saved_path") or "").resolve()
    if not target.is_file() or not target.is_relative_to(base_dir):
        raise HTTPException(status_code=404, detail="Archivo adjunto no disponible")

    fname = Path(att.get("filename") or target.name).name
    mime = att.get("mime_type") or "application/octet-stream"
    if preview == 1 and mime.startswith("image/"):
        return FileResponse(path=str(target), media_type=mime)
    return FileResponse(
        path=str(target),
        media_type="application/octet-stream",
        filename=fname,
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.post("/{email_id}/bookmark")
def toggle_email_bookmark(case_id: str, email_id: int) -> dict[str, Any]:
    db_path = _get_case_db_path(case_id)
    with get_case_db(db_path) as conn:
        art = conn.execute("SELECT id, name, summary FROM artifacts WHERE id = ?", (email_id,)).fetchone()
        if not art:
            raise HTTPException(status_code=404, detail="Correo no encontrado")
        existing = conn.execute(
            "SELECT id FROM bookmarks WHERE target_type = 'artifact' AND target_id = ?",
            (str(email_id),),
        ).fetchone()
        if existing:
            conn.execute("DELETE FROM bookmarks WHERE id = ?", (existing["id"],))
            bookmarked = False
        else:
            conn.execute(
                "INSERT INTO bookmarks (target_type, target_id, title, notes, created_by, created_at_utc) VALUES ('artifact', ?, ?, ?, 'perito', ?)",
                (str(email_id), art["name"] or "Correo", art["summary"] or "", utc_now_iso()),
            )
            bookmarked = True
    log_audit_event(db_path, "perito", "email_bookmark_toggle", "email_viewer", details={"email_id": email_id, "bookmarked": bookmarked})
    return {"email_id": email_id, "is_bookmarked": bookmarked}
