"""Analítica dinámica de informes, saneamiento estructural, deduplicación, KPIs y gráficos."""

import base64
from collections import defaultdict
from datetime import datetime, timezone
import io
import json
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from backend.core.database import get_case_db
from backend.core.taxonomy import CANONICAL_LABELS, CATEGORY_PRIORITY, classify_artifact
from backend.modules.base import ForensicPlugin
from backend.modules.registry import plugin_registry

MADRID_TZ = ZoneInfo("Europe/Madrid")

WIN_NOISE_SUBSTRINGS = (
    "/windows/winsxs/",
    "/windows/system32/",
    "/windows/system32/driverstore/",
    "watux",
    "/windows/installer/",
    "/appdata/local/temp/",
    "/temp/",
    "/cache/",
    "/sysvol/",
    "/$attrdef",
    "/$badclus",
    "/$bitmap",
    "/$boot",
    "/$logfile",
    "/$mft",
    "/$mftmirr",
    "/$upcase",
    "/$volume",
    "/$extend",
    "/$rmmetadata",
    "/$txflog",
    "/$secure",
    "/$quota",
    "/$objid",
    "/$reparse",
)

LINUX_NOISE_SUBSTRINGS = (
    "/usr/share/man/",
    "/usr/share/doc/",
    "/usr/lib/",
    "/usr/include/",
    "/lib/",
    "/lib64/",
    "/proc/",
    "/sys/",
    "/var/cache/",
    "/var/lib/dpkg/",
    "/var/lib/apt/",
    "/var/lib/rpm/",
)

MACOS_NOISE_SUBSTRINGS = (
    "/system/library/caches/",
    "/system/library/fonts/",
    "/system/library/frameworks/",
    "/system/library/coreservices/resources/",
    "/private/var/vm/",
    "/usr/share/man/",
)


class _DefaultMeta(ForensicPlugin):
    def run(self, case_db_path: Path, evidence_path: Path, output_dir: Path, actor: str = "system", **kwargs: Any) -> Any:
        return None


_DEFAULT_PLUGIN = _DefaultMeta()


def is_system_noise(path: str, name: str = "", target_os: str = "any") -> bool:
    """Filtro anti-ruido específico según el sistema operativo detectado."""
    norm_path = (path or "").replace("\\", "/").lower()
    norm_name = (name or "").lower()
    tos = (target_os or "any").strip().lower()
    blob = f"{norm_path} {norm_name}"

    if tos == "windows":
        if norm_path.endswith(".ni.exe") or norm_name.endswith(".ni.exe"):
            return True
        return any(pat in blob for pat in WIN_NOISE_SUBSTRINGS)

    if tos == "linux":
        return any(pat in blob for pat in LINUX_NOISE_SUBSTRINGS)

    if tos == "macos":
        # Prohibido descartar /Users/*/Library/ o Library/ del usuario
        return any(pat in blob for pat in MACOS_NOISE_SUBSTRINGS)

    # Modo mixto/desconocido: solo ruido inequívoco de bajo nivel
    safe_patterns = (
        "/windows/winsxs/",
        "/windows/system32/",
        "watux",
        "/$mft",
        "/$extend",
        "/$rmmetadata",
        "/$bitmap",
        "/$upcase",
        "/$attrdef",
        "/$badclus",
        "/$logfile",
        "/$txflog",
        "/usr/share/man/",
        "/system/library/caches/",
    )
    return any(pat in blob for pat in safe_patterns)


def to_madrid_time(ts_str: str | None) -> tuple[str, str, str]:
    """Devuelve (fecha_hora_madrid, fecha_dia_madrid, fecha_hora_utc)."""
    s_ts = str(ts_str or "").strip().lower()
    if not s_ts or s_ts in ("none", "null", "n/d", "fecha desconocida", "2026-01-01t00:00:00z") or s_ts.startswith(("1970-01-01", "2001-01-01")):
        return ("N/D", "", "N/D")
    try:
        dt = datetime.fromisoformat(str(ts_str).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt_utc = dt.astimezone(timezone.utc)
        dt_mad = dt.astimezone(MADRID_TZ)
        return (
            dt_mad.strftime("%d/%m/%Y %H:%M:%S %Z"),
            dt_mad.strftime("%Y-%m-%d"),
            dt_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
        )
    except Exception:
        return ("N/D", "", "N/D")


def _is_raw_spotlight_noise(summary: str, path: str) -> bool:
    s = (summary or "").lower()
    p = (path or "").lower()
    if "spotlight-datavolume" in s and "parent_id" in s and "/" not in p and "\\" not in p:
        return True
    return False


def _is_daemon_account(cat: str, name: str, summary: str) -> bool:
    if cat != "Información del Sistema y Cuentas":
        return False
    n = (name or "").strip()
    s = (summary or "").lower()
    if "(deleted)" in n.lower() or "(deleted)" in s or n.lower() == "root":
        return False
    if n.startswith("_"):
        return True
    return False


def _is_meaningless_detail(mod_id: str, path: str, name: str, summary: str) -> bool:
    """Descarta registros cuyo contenido es solo el nombre técnico del módulo o vacío."""
    s = (summary or "").strip().lower().rstrip(":")
    p = (path or "").strip().lower()
    n = (name or "").strip().lower()
    m = (mod_id or "").strip().lower()
    if not s and not p:
        return True
    if not p and s in (m, f"{m}:", n) and n in ("", m):
        return True
    if not p and len(s) <= len(m) + 2 and s.startswith(m):
        return True
    return False


def build_dynamic_case_analytics(case_db_path: Path) -> dict[str, Any]:
    """Construye la analítica completa saneada, deduplicada y dirigida por la taxonomía canónica."""
    with get_case_db(case_db_path) as conn:
        caso = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM case_metadata").fetchall()}
        evidences = [dict(r) for r in conn.execute("SELECT * FROM evidences ORDER BY acquired_at_utc").fetchall()]
        all_artifacts = [
            dict(r)
            for r in conn.execute("SELECT * FROM artifacts ORDER BY timestamp_utc ASC, id ASC").fetchall()
        ]
        alerts = [dict(r) for r in conn.execute("SELECT * FROM alerts ORDER BY timestamp_utc ASC, id ASC").fetchall()]
        bookmarks = [dict(r) for r in conn.execute("SELECT * FROM bookmarks ORDER BY id ASC").fetchall()]
        module_runs = [dict(r) for r in conn.execute("SELECT * FROM module_runs ORDER BY started_at_utc ASC").fetchall()]
        audit_logs = [dict(r) for r in conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()]
        try:
            timestamps_raw = [dict(r) for r in conn.execute("SELECT * FROM timestamps ORDER BY id ASC").fetchall()]
        except Exception:
            timestamps_raw = []

    target_os = (caso.get("target_os") or "any").strip().lower()
    categories: dict[str, dict[str, Any]] = {}
    used_modules: dict[str, dict[str, str]] = {}
    timeline_events: list[dict[str, Any]] = []
    seen_dedup: set[tuple[str, str, str, str]] = set()
    daemon_omitted = 0

    for art in all_artifacts:
        mod_id = art.get("source_module") or ""
        path = art.get("path") or ""
        name = art.get("name") or ""
        summary = art.get("summary") or ""
        art_type_low = (art.get("artifact_type") or "").lower()

        # 1. Descartar contenido meramente técnico/vacío
        if _is_meaningless_detail(mod_id, path, name, summary):
            continue

        if _is_raw_spotlight_noise(summary, path):
            continue

        # 2. Filtro anti-ruido sensible al SO (aplica sobre entradas de sistema de archivos o rutas brutas)
        if is_system_noise(path, name, target_os=target_os) or is_system_noise(summary, name, target_os=target_os):
            continue

        pl = plugin_registry.get(mod_id)
        formatter = pl if pl is not None else _DEFAULT_PLUGIN
        mod_name = pl.name if pl is not None else mod_id
        mod_desc = pl.description if pl is not None else "Módulo forense ejecutado"

        try:
            raw_dict = json.loads(art.get("raw_json") or "{}")
        except Exception:
            raw_dict = {}

        BUILTIN_MODS = {
            "tsk_evidence", "mftecmd", "rbcmd", "photorec", "recmd", "lecmd", "sbecmd",
            "pecmd", "amcacheparser", "appcompatcache", "jlecmd", "srumecmd", "wxtcmd",
            "evtxecmd", "hayabusa", "chainsaw", "yara", "hindsight", "firefox_native",
            "email_parser", "exiftool", "volatility3", "aleapp", "ileapp",
            "linux_artifacts", "dissect_runner", "mac_apt", "plaso", "bulk_extractor", "kape",
        }
        raw_cat = raw_dict.get("report_category") if isinstance(raw_dict, dict) else None
        if raw_cat and isinstance(raw_cat, str) and raw_cat.strip() in CANONICAL_LABELS:
            cat = raw_cat.strip()
        elif pl is not None and mod_id.lower() not in BUILTIN_MODS and getattr(pl, "report_category", None):
            cat = pl.report_category
        else:
            cat = classify_artifact(
                mod_id,
                art_type_low,
                target_os=target_os,
                raw_source=f"{path} {summary} {art.get('raw_json') or ''}",
            )

        if _is_daemon_account(cat, name, summary):
            daemon_omitted += 1
            continue

        prio = CATEGORY_PRIORITY.get(cat, 2)
        mad_ts, mad_day, utc_ts = to_madrid_time(art.get("timestamp_utc"))

        # 3. Deduplicación estructural (conservando registros válidos aunque mad_ts sea N/D)
        dedup_key = (mad_ts, (art.get("user") or "").lower(), mod_id.lower(), (path or summary).strip().lower())
        if dedup_key in seen_dedup:
            continue
        seen_dedup.add(dedup_key)

        phrase = formatter.format_human_event(art)
        used_modules[mod_id] = {"module_id": mod_id, "name": mod_name, "description": mod_desc, "category": cat}

        bucket = categories.setdefault(
            cat,
            {"category": cat, "min_priority": prio, "items": [], "days": set(), "modules": set()},
        )
        bucket["min_priority"] = min(bucket["min_priority"], prio)
        bucket["modules"].add(mod_id)
        if mad_day:
            bucket["days"].add(mad_day)
        item_entry = {
            "id": art.get("id"),
            "priority": prio,
            "timestamp_utc": art.get("timestamp_utc") or "",
            "ts_madrid": mad_ts,
            "ts_utc": utc_ts,
            "day_madrid": mad_day,
            "module": mod_id,
            "path": path,
            "name": name,
            "user": art.get("user") or "",
            "phrase": phrase,
            "summary": summary or path,
        }
        bucket["items"].append(item_entry)
        if mad_ts != "N/D":
            timeline_events.append(item_entry)

    active_categories: list[dict[str, Any]] = []
    for cat, data in sorted(categories.items(), key=lambda kv: (kv[1]["min_priority"], kv[0])):
        if not data["items"]:
            continue
        data["count"] = len(data["items"])
        data["modules"] = sorted(data["modules"])
        data["days"] = sorted(data["days"])
        active_categories.append(data)

    if daemon_omitted > 0 and "Información del Sistema y Cuentas" in categories:
        categories["Información del Sistema y Cuentas"]["items"].append(
            {
                "priority": 2,
                "timestamp_utc": "",
                "ts_madrid": "N/D",
                "ts_utc": "N/D",
                "day_madrid": "",
                "module": "system",
                "path": "",
                "name": "Cuentas de sistema",
                "user": "",
                "phrase": f"Se omiten {daemon_omitted} cuentas internas de demonios del sistema (_*).",
                "summary": f"Se omiten {daemon_omitted} cuentas internas de demonios del sistema.",
            }
        )

    dedup_tl: list[dict[str, Any]] = []
    seen_tl: set[tuple[str, str, str]] = set()
    for ev in timeline_events:
        tk = (ev["ts_utc"], ev["module"], ev["summary"])
        if tk not in seen_tl:
            seen_tl.add(tk)
            dedup_tl.append(ev)
    timeline_events = sorted(dedup_tl, key=lambda x: x["timestamp_utc"])

    kpis: list[dict[str, str]] = []
    if alerts:
        kpis.append({"label": "Alertas Verificadas", "value": str(len(alerts)), "sub": "Detecciones / Correlación"})
    for cat_data in active_categories:
        if len(kpis) >= 4:
            break
        days = cat_data["days"]
        sub = f"{days[0]} → {days[-1]}" if len(days) > 1 else (days[0] if days else ", ".join(cat_data["modules"]))
        kpis.append({"label": cat_data["category"], "value": str(cat_data["count"]), "sub": sub})

    charts = _generate_charts(active_categories, timeline_events)

    # Enriquecer bookmarks con timestamp Madrid/UTC, referencia original y SHA-256
    art_by_id = {str(a["id"]): a for a in all_artifacts if a.get("id") is not None}
    enriched_bookmarks: list[dict[str, Any]] = []
    for bm in bookmarks:
        t_type = str(bm.get("target_type") or "")
        t_id = str(bm.get("target_id") or "")
        matched_art = art_by_id.get(t_id) if t_type in ("artifact", "email") else None
        raw_obj: dict[str, Any] = {}
        if matched_art:
            try:
                raw_obj = json.loads(matched_art.get("raw_json") or "{}")
            except Exception:
                raw_obj = {}
        ts_src = (matched_art.get("timestamp_utc") if matched_art else None) or bm.get("created_at_utc")
        bm_mad, _, bm_utc = to_madrid_time(ts_src)
        sha_val = ""
        if isinstance(raw_obj, dict):
            sha_val = str(raw_obj.get("sha256") or raw_obj.get("file_sha256") or raw_obj.get("hash") or "")
        if not sha_val and bm.get("notes"):
            import re as _re
            m_sha = _re.search(r"\b[a-fA-F0-9]{64}\b", str(bm["notes"]))
            if m_sha:
                sha_val = m_sha.group(0).lower()
        ref_str = (
            (matched_art.get("path") or matched_art.get("summary") or matched_art.get("name") or "")
            if matched_art
            else f"{t_type} #{t_id}"
        )
        cat_lbl = (
            str(raw_obj.get("report_category") or "") if isinstance(raw_obj, dict) else ""
        ) or (str(bm.get("tags") or "").strip() or "Marcador pericial")
        enriched_bookmarks.append({
            **bm,
            "category": cat_lbl,
            "ts_madrid": bm_mad,
            "ts_utc": bm_utc,
            "source_ref": ref_str,
            "hash_sha256": sha_val,
            "artifact_db_id": matched_art.get("id") if matched_art else None,
        })

    timestamps: list[dict[str, Any]] = []
    for ts in timestamps_raw:
        ts_path = Path(str(ts.get("tsr_path") or ""))
        timestamps.append({
            **ts,
            "tsr_filename": ts_path.name if ts_path.name else f"seal_{ts.get('id')}.tsr",
        })

    return {
        "caso": caso,
        "evidences": evidences,
        "active_categories": active_categories,
        "used_modules": list(used_modules.values()),
        "alerts": alerts,
        "bookmarks": enriched_bookmarks,
        "timeline": timeline_events[:100],
        "module_runs": module_runs,
        "audit_logs": audit_logs,
        "timestamps": timestamps,
        "kpis": kpis,
        "charts": charts,
    }


def _generate_charts(active_categories: list[dict[str, Any]], timeline: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Genera gráficos PNG (200 DPI) en base64 usando matplotlib si hay datos suficientes."""
    charts: list[dict[str, str]] = []
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        return charts

    by_day_cat: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    all_days: set[str] = set()
    for ev in timeline:
        if ev["day_madrid"]:
            all_days.add(ev["day_madrid"])
            by_day_cat[ev["day_madrid"]][ev["module"]] += 1

    if len(all_days) > 1:
        days_sorted = sorted(all_days)[-14:]
        fig, ax = plt.subplots(figsize=(7.5, 2.8), dpi=200)
        totals = [sum(by_day_cat[d].values()) for d in days_sorted]
        ax.bar(days_sorted, totals, color="#0B3DBA")
        ax.set_title("Actividad Relevante por Fecha (Europe/Madrid)", fontsize=10, fontweight="bold", color="#111827")
        ax.tick_params(axis="x", rotation=30, labelsize=7)
        ax.tick_params(axis="y", labelsize=8)
        ax.grid(axis="y", linestyle="--", alpha=0.4)
        fig.tight_layout()
        buf = io.BytesIO()
        fig.savefig(buf, format="png", dpi=200)
        plt.close(fig)
        charts.append({"title": "Actividad Relevante por Fecha", "b64": base64.b64encode(buf.getvalue()).decode("ascii")})

    if len(active_categories) >= 2:
        fig, ax = plt.subplots(figsize=(7.5, 2.6), dpi=200)
        import textwrap
        labels = [textwrap.fill(c["category"], 26) for c in active_categories[:9]]
        values = [c["count"] for c in active_categories[:9]]
        ax.barh(labels[::-1], values[::-1], color="#0B3DBA")
        ax.set_title("Distribución de Hallazgos por Categoría Canónica", fontsize=10, fontweight="bold", color="#111827")
        ax.tick_params(axis="both", labelsize=8)
        ax.grid(axis="x", linestyle="--", alpha=0.4)
        fig.subplots_adjust(left=0.36)
        fig.tight_layout()
        buf = io.BytesIO()
        fig.savefig(buf, format="png", dpi=200, bbox_inches="tight")
        plt.close(fig)
        charts.append({"title": "Distribución por Categoría", "b64": base64.b64encode(buf.getvalue()).decode("ascii")})

    return charts
