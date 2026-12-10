"""Endpoints REST para gestión de casos, evidencias y auditoría forense."""

from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from backend.core.audit import get_audit_logs, verify_audit_chain
from backend.core.case_manager import CaseManager
from backend.core.demo_case import create_demo_case

router = APIRouter(prefix="/api/cases", tags=["cases"])
case_manager = CaseManager()


class CreateCaseRequest(BaseModel):
    case_number: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    examiner: str = Field(..., min_length=1)
    requester: str = ""
    description: str = ""


class UpdateCaseStatusRequest(BaseModel):
    status: str = Field(..., pattern="^(open|closed)$")
    actor: str = "system"


class RegisterEvidenceRequest(BaseModel):
    name: str = Field(..., min_length=1)
    source_path: str = Field(..., min_length=1)
    evidence_type: str = Field(..., min_length=1)
    actor: str = Field(..., min_length=1)
    notes: str = ""


@router.get("")
def list_cases() -> list[dict[str, Any]]:
    return case_manager.list_cases()


@router.post("/demo", status_code=201)
def load_demo_case() -> dict[str, Any]:
    return create_demo_case(case_manager)


@router.post("", status_code=201)
def create_case(payload: CreateCaseRequest) -> dict[str, Any]:
    return case_manager.create_case(
        case_number=payload.case_number,
        title=payload.title,
        examiner=payload.examiner,
        requester=payload.requester,
        description=payload.description,
    )


@router.get("/{case_id}")
def get_case(case_id: str) -> dict[str, Any]:
    case = case_manager.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Caso no encontrado")
    return case


@router.patch("/{case_id}/status")
def update_case_status(case_id: str, payload: UpdateCaseStatusRequest) -> dict[str, Any]:
    updated = case_manager.update_case_status(case_id, payload.status, payload.actor)
    if not updated:
        raise HTTPException(status_code=404, detail="Caso no encontrado")
    return updated


@router.get("/{case_id}/evidences")
def list_evidences(case_id: str) -> list[dict[str, Any]]:
    try:
        return case_manager.list_evidences(case_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/{case_id}/evidences", status_code=201)
def register_evidence(case_id: str, payload: RegisterEvidenceRequest) -> dict[str, Any]:
    try:
        return case_manager.register_evidence(
            case_id=case_id,
            name=payload.name,
            source_path=payload.source_path,
            evidence_type=payload.evidence_type,
            actor=payload.actor,
            notes=payload.notes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/{case_id}/audit")
def list_audit_logs(case_id: str, limit: int = 100, offset: int = 0, module: str | None = None) -> list[dict[str, Any]]:
    case = case_manager.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Caso no encontrado")
    return get_audit_logs(Path(case["db_path"]), limit=limit, offset=offset, module=module)


@router.get("/{case_id}/audit/verify")
def verify_case_audit(case_id: str) -> dict[str, Any]:
    case = case_manager.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Caso no encontrado")
    return verify_audit_chain(Path(case["db_path"]))



class UpdateCaseRequest(BaseModel):
    case_number: str | None = None
    title: str | None = None
    examiner: str | None = None
    requester: str | None = None
    description: str | None = None
    status: str | None = None


@router.put("/{case_id}")
def update_case_endpoint(case_id: str, payload: UpdateCaseRequest) -> dict[str, Any]:
    updated = case_manager.update_case(
        case_id=case_id,
        case_number=payload.case_number,
        title=payload.title,
        examiner=payload.examiner,
        requester=payload.requester,
        description=payload.description,
        status=payload.status,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Caso no encontrado")
    return updated


@router.delete("/{case_id}", status_code=204)
def delete_case_endpoint(case_id: str) -> None:
    if not case_manager.delete_case(case_id):
        raise HTTPException(status_code=404, detail="Caso no encontrado")


@router.get("/{case_id}/stats")
def get_case_stats(case_id: str) -> dict[str, Any]:
    import json
    from backend.core.database import get_case_db
    from backend.core.taxonomy import CANONICAL_LABELS, classify_artifact

    case = case_manager.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Caso no encontrado")

    with get_case_db(Path(case["db_path"])) as conn:
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM case_metadata").fetchall()}
        target_os = meta.get("target_os", "unknown")
        critical_alerts = conn.execute("SELECT COUNT(*) FROM alerts WHERE LOWER(severity) IN ('critical', 'high')").fetchone()[0]
        rows = conn.execute("SELECT source_module, artifact_type, path, summary, raw_json FROM artifacts").fetchall()

    total_artifacts = len(rows)
    usb_count = 0
    deleted_count = 0
    for r in rows:
        raw_cat = None
        if r["raw_json"]:
            try:
                raw_cat = json.loads(r["raw_json"]).get("report_category")
            except Exception:
                pass
        cat = raw_cat if (raw_cat in CANONICAL_LABELS) else classify_artifact(
            r["source_module"] or "",
            r["artifact_type"] or "",
            target_os=target_os,
            raw_source=f"{r['path'] or ''} {r['summary'] or ''} {r['raw_json'] or ''}",
        )
        if cat == "Dispositivos USB y Almacenamiento":
            usb_count += 1
        elif cat == "Archivos Eliminados":
            deleted_count += 1

    return {
        "total_artifacts": total_artifacts,
        "critical_alerts": critical_alerts,
        "usb_count": usb_count,
        "deleted_count": deleted_count,
        "target_os": target_os,
        "os_label": meta.get("os_label", "No consta en la evidencia analizada"),
        "hostname": meta.get("hostname", ""),
    }


@router.get("/{case_id}/dashboard")
def get_case_dashboard(case_id: str) -> dict[str, Any]:
    from backend.core.cache import cached_by_db

    case = case_manager.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Caso no encontrado")
    db_path = Path(case["db_path"])
    return cached_by_db("dashboard", db_path, case["case_id"], lambda: _compute_case_dashboard(case, db_path))


def _compute_case_dashboard(case: dict[str, Any], db_path: Path) -> dict[str, Any]:
    case_id = case["case_id"]
    from datetime import datetime, timezone
    import json
    from zoneinfo import ZoneInfo
    from backend.api.analysis import get_artifacts_tree
    from backend.core.database import ensure_case_schema_migrations, get_case_db

    madrid_tz = ZoneInfo("Europe/Madrid")

    def _to_madrid(ts: str) -> str:
        if not ts:
            return ""
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(madrid_tz).strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            return ts

    tree = get_artifacts_tree(case_id=case_id, hide_system_noise=False)
    categories_summary = [c for c in tree["categories"] if c["count"] > 0]

    with get_case_db(db_path) as conn:
        ensure_case_schema_migrations(conn)
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM case_metadata").fetchall()}

        fallback_profile: dict[str, Any] = {}
        if meta.get("os_profile_json"):
            try:
                fallback_profile = json.loads(meta["os_profile_json"])
            except Exception:
                fallback_profile = {}

        ev_rows = conn.execute("SELECT * FROM evidences ORDER BY acquired_at_utc ASC").fetchall()
        evidences: list[dict[str, Any]] = []
        for ev in ev_rows:
            prof: dict[str, Any] = {}
            raw_prof = ev["os_profile_json"] if "os_profile_json" in ev.keys() else ""
            if raw_prof and raw_prof != "{}":
                try:
                    prof = json.loads(raw_prof)
                except Exception:
                    prof = {}
            if not prof or prof.get("os_family", "unknown") == "unknown":
                prof = dict(fallback_profile)

            ev_id = ev["evidence_id"]
            user_last_seen: dict[str, str] = {}
            for ur in conn.execute(
                "SELECT user, MAX(timestamp_utc) AS last_ts FROM artifacts WHERE evidence_id = ? AND user != '' GROUP BY user",
                (ev_id,),
            ).fetchall():
                raw_u = str(ur["user"] or "").strip()
                if raw_u.lower().startswith("context:"):
                    raw_u = raw_u[8:].strip()
                short_u = raw_u.rsplit("\\", 1)[-1].strip().lower()
                if short_u and ur["last_ts"]:
                    prev = user_last_seen.get(short_u, "")
                    if str(ur["last_ts"]) > prev:
                        user_last_seen[short_u] = str(ur["last_ts"])

            ev_agg = conn.execute(
                "SELECT MAX(timestamp_utc) AS max_ts, MAX(host) AS max_host FROM artifacts WHERE evidence_id = ?",
                (ev_id,),
            ).fetchone()
            ev_last_ts = str(ev_agg["max_ts"] or "") if ev_agg else ""
            ev_host = str(ev_agg["max_host"] or "").split(".")[0] if (ev_agg and ev_agg["max_host"]) else ""

            raw_users = prof.get("users") or []
            classified_users: list[dict[str, str]] = []
            for u in raw_users:
                u_str = str(u).strip()
                low = u_str.lower()
                if "deleted" in low:
                    kind = "deleted"
                elif low in ("guest", "root", "administrator", "deleted users", "shared", "public", "default") or low.startswith("_"):
                    kind = "system"
                else:
                    kind = "active"
                last_utc = user_last_seen.get(low, "")
                classified_users.append({
                    "name": u_str,
                    "kind": kind,
                    "last_seen_madrid": _to_madrid(last_utc) if last_utc else "",
                })

            src_p = str(ev["source_path"] or "")
            os_fam = prof.get("os_family") or meta.get("target_os") or "unknown"
            evidences.append(
                {
                    "evidence_id": ev_id,
                    "filename": Path(src_p).name if src_p else ev["name"],
                    "name": ev["name"],
                    "source_path": src_p,
                    "evidence_type": ev["evidence_type"],
                    "size_bytes": int(ev["size_bytes"] or 0),
                    "sha256": ev["sha256"] or "",
                    "integrity_status": ev["integrity_status"] or "pending",
                    "os_family": os_fam,
                    "os_label": prof.get("os_label") or meta.get("os_label") or "No consta en la evidencia analizada",
                    "os_version": prof.get("os_version") or meta.get("os_version") or "",
                    "filesystem": prof.get("filesystem") or "",
                    "hostname": prof.get("hostname") or ev_host or (meta.get("hostname") if os_fam != "windows" else ""),
                    "architecture": prof.get("architecture") or ("x64" if os_fam == "windows" else ""),
                    "timezone": prof.get("timezone") or "",
                    "last_activity_madrid": _to_madrid(ev_last_ts) if ev_last_ts else "",
                    "users": classified_users,
                }
            )

        # Deduplicación estricta de alertas por (rule_name, title, severity, description)
        alert_rows = conn.execute(
            "SELECT id, severity, rule_name, category, title, description, timestamp_utc, acknowledged FROM alerts ORDER BY id ASC"
        ).fetchall()
        dedup_map: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        for a in alert_rows:
            sev_up = (a["severity"] or "INFO").strip().upper()
            key = (
                (a["rule_name"] or "").strip(),
                (a["title"] or "").strip(),
                sev_up,
                (a["description"] or "").strip(),
            )
            if key not in dedup_map:
                dedup_map[key] = {
                    "id": a["id"],
                    "severity": sev_up,
                    "rule_name": a["rule_name"],
                    "category": a["category"],
                    "title": a["title"],
                    "description": a["description"],
                    "occurrences": 1,
                    "first_seen_utc": a["timestamp_utc"] or "",
                    "first_seen_madrid": _to_madrid(a["timestamp_utc"] or ""),
                    "acknowledged": bool(a["acknowledged"]),
                }
            else:
                dedup_map[key]["occurrences"] += 1

        sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        dedup_alerts = sorted(
            dedup_map.values(),
            key=lambda x: (sev_rank.get(x["severity"], 9), -x["id"]),
        )
        critical_high_count = sum(1 for a in dedup_alerts if a["severity"] in ("CRITICAL", "HIGH"))
        unique_alerts_count = sum(1 for a in dedup_alerts if a["severity"] in ("CRITICAL", "HIGH", "MEDIUM"))

        audit_rows = conn.execute(
            "SELECT id, timestamp_utc, actor, action, module, status, details_json FROM audit_log ORDER BY id DESC LIMIT 15"
        ).fetchall()
        audit_log = [
            {
                "id": r["id"],
                "timestamp_utc": r["timestamp_utc"],
                "timestamp_madrid": _to_madrid(r["timestamp_utc"]),
                "actor": r["actor"],
                "action": r["action"],
                "module": r["module"],
                "status": r["status"],
                "details_json": r["details_json"],
            }
            for r in audit_rows
        ]

    return {
        "case_info": {
            "case_id": case["case_id"],
            "case_code": case["case_number"],
            "title": case["title"],
            "created_at": case["created_at_utc"],
            "investigator": case["examiner"],
            "total_artifacts": tree["total"],
            "bookmarked_count": tree["quick_filters"]["bookmarked"],
            "unique_alerts_count": unique_alerts_count,
            "critical_high_alerts_count": critical_high_count,
        },
        "evidences": evidences,
        "categories_summary": categories_summary,
        "alerts": dedup_alerts,
        "audit_log": audit_log,
    }
