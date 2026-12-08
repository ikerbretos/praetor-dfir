"""Motor de Extracción de Entidades y Relaciones forenses."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from email.utils import getaddresses
import hashlib
import ipaddress
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

from backend.core.artifact_classifier import normalize_logical_path
from backend.core.artifact_registry import artifact_registry, extract_tag_from_summary
from backend.core.database import get_case_db

MADRID_TZ = ZoneInfo("Europe/Madrid")

# Ruido técnico masivo excluido por defecto en SQL
EXCLUDED_NOISE_ARTIFACT_IDS = (
    "macos_fsevents",
    "macos_spotlight",
    "win_mft",
    "win_usn",
)

SYSTEM_ACCOUNT_NAMES = {
    "guest",
    "shared",
    "public",
    "default",
    "default user",
    "all users",
    "deleted users",
    "nobody",
    "daemon",
    "sys",
    "sync",
    "www-data",
    "local service",
    "network service",
    "system",
}

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_USER_PATH_RE = re.compile(r"(?:^|/)(?:Users|home)/([^/]+)", re.IGNORECASE)

_MULTI_PART_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.es", "org.es", "gob.es", "edu.es",
    "com.au", "com.br", "co.jp", "co.in",
}

_FILE_HIGH_VALUE_IDS = {
    "macos_trash",
    "win_recycle_bin",
    "linux_trash",
    "macos_recent_items",
    "macos_quarantine",
    "win_lnk",
    "win_jump_lists",
    "win_prefetch",
    "linux_recent_docs",
}

_BROWSER_IDS = {"cross_firefox", "cross_chromium", "macos_safari"}


def _make_node_id(ntype: str, key: str) -> str:
    digest = hashlib.sha1(f"{ntype}:{key.lower()}".encode("utf-8")).hexdigest()[:12]
    return f"{ntype}_{digest}"


def _is_system_account(username: str) -> bool:
    u = (username or "").strip()
    if not u:
        return True
    low = u.lower()
    if low.startswith("_"):
        return True
    if low in SYSTEM_ACCOUNT_NAMES:
        return True
    if low in ("root",):
        return True
    return False


def _normalize_user_name(raw_user: str) -> str:
    u = (raw_user or "").strip().strip("/\\")
    if not u or "@" in u:
        return ""
    if u.lower().startswith("context:"):
        u = u[8:].strip()
    if "\\" in u:
        dom, uname = u.rsplit("\\", 1)
        if dom.strip().upper() == "NT AUTHORITY":
            return ""
        u = uname.strip()
    if u.endswith("$") or u.upper().startswith("S-1-5-"):
        return ""
    if u.lower() in ("unknown", "n/d", "none", "null", "(none)", "interactive", "defaultuser0", "-"):
        return ""
    return u


def _extract_user_from_path(path_str: str) -> str:
    norm = (path_str or "").replace("\\", "/")
    m = _USER_PATH_RE.search(norm)
    if m:
        cand = m.group(1).strip()
        if cand.lower() not in ("shared", "public", "default", "all users", "deleted users"):
            return cand
    if "/private/var/root" in norm.lower() or norm.lower().startswith("/root/"):
        return "root"
    return ""


def _extract_root_domain(url_or_host: str) -> str:
    s = (url_or_host or "").strip()
    if not s:
        return ""
    if "://" in s:
        host = urlparse(s).hostname or ""
    else:
        host = s.split("/", 1)[0].split(":", 1)[0]
    host = host.strip().lstrip(".").lower()
    if not host or "." not in host:
        return ""
    try:
        ipaddress.ip_address(host)
        return ""
    except ValueError:
        pass
    parts = [p for p in host.split(".") if p]
    if len(parts) < 2:
        return ""
    last2 = ".".join(parts[-2:])
    if last2 in _MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last2


def _extract_emails_from_field(val: Any) -> list[str]:
    if not val:
        return []
    if isinstance(val, list):
        raw_text = ", ".join(str(x) for x in val if x)
    else:
        raw_text = str(val)
    found: list[str] = []
    for _name, addr in getaddresses([raw_text]):
        addr_clean = addr.strip().lower()
        if addr_clean and "@" in addr_clean and "." in addr_clean.split("@", 1)[1]:
            if addr_clean not in found:
                found.append(addr_clean)
    if not found:
        for m in _EMAIL_RE.findall(raw_text):
            mc = m.lower()
            if mc not in found:
                found.append(mc)
    return found


def _is_external_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


def _to_madrid_str(ts_utc: str) -> str:
    if not ts_utc:
        return ""
    try:
        dt = datetime.fromisoformat(ts_utc.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(MADRID_TZ).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ts_utc


def _extract_graph_data(case_db_path: Path, exclude_system_accounts: bool = True, evidence_id: str | None = None) -> dict[str, Any]:
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}
    artifact_records: dict[int, dict[str, Any]] = {}

    def ensure_node(ntype: str, label: str, extra: dict[str, Any] | None = None) -> str:
        clean_label = (label or "").strip()
        nid = _make_node_id(ntype, clean_label)
        if nid not in nodes:
            nodes[nid] = {
                "id": nid,
                "label": clean_label,
                "type": ntype,
                "artifact_ids": set(),
                "meta": extra or {},
            }
        elif extra:
            nodes[nid]["meta"].update(extra)
        return nid

    def add_edge(src_id: str, dst_id: str, relation: str, aid: int) -> None:
        if not src_id or not dst_id or src_id == dst_id:
            return
        nodes[src_id]["artifact_ids"].add(aid)
        nodes[dst_id]["artifact_ids"].add(aid)
        key = (src_id, dst_id, relation)
        if key not in edges:
            edges[key] = {
                "id": f"e_{hashlib.sha1(f'{src_id}:{dst_id}:{relation}'.encode()).hexdigest()[:12]}",
                "source": src_id,
                "target": dst_id,
                "relation_type": relation,
                "weight": 0,
                "artifact_ids": [],
                "_seen_aids": set(),
            }
        e = edges[key]
        e["weight"] += 1
        if aid not in e["_seen_aids"]:
            e["_seen_aids"].add(aid)
            e["artifact_ids"].append(aid)

    with get_case_db(case_db_path) as conn:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(artifacts)").fetchall()}
        has_aid_col = "artifact_id" in cols
        has_os_col = "os_family" in cols

        placeholders = ",".join("?" for _ in EXCLUDED_NOISE_ARTIFACT_IDS)
        # Sembrar usuarios y host reales desde evidences.os_profile_json (Windows / macOS / Linux)
        ev_cols = {r[1] for r in conn.execute("PRAGMA table_info(evidences)").fetchall()}
        ev_filter = (evidence_id or "").strip()
        if ev_filter.lower() == "all":
            ev_filter = ""
        if "os_profile_json" in ev_cols:
            ev_sql = "SELECT os_profile_json FROM evidences WHERE evidence_id = ?" if ev_filter else "SELECT os_profile_json FROM evidences"
            ev_params = [ev_filter] if ev_filter else []
            for evr in conn.execute(ev_sql, ev_params).fetchall():
                try:
                    prof = json.loads(evr["os_profile_json"] or "{}")
                    for u in (prof.get("users") or []):
                        un = _normalize_user_name(str(u))
                        if un and (not exclude_system_accounts or not _is_system_account(un)):
                            ensure_node("user", un)
                    hn = (prof.get("hostname") or "").strip()
                    if hn:
                        ensure_node("network_device", f"Host: {hn}")
                except Exception:
                    pass

        if has_aid_col:
            sql = f"""
                SELECT id, artifact_type, source_module, timestamp_utc, path, name, user, host, summary,
                       CASE WHEN source_module = 'evtxecmd' THEN '{{}}' ELSE raw_json END AS raw_json,
                       artifact_id, {"os_family" if has_os_col else "'' AS os_family"}
                FROM artifacts
                WHERE COALESCE(artifact_id, '') NOT IN ({placeholders})
                  AND (source_module != 'evtxecmd' OR (user != '' AND user NOT LIKE 'NT AUTHORITY%' AND user NOT LIKE 'S-1-5-%'))
                  {"AND evidence_id = ?" if ev_filter else ""}
            """
            sql_params = [*EXCLUDED_NOISE_ARTIFACT_IDS, ev_filter] if ev_filter else list(EXCLUDED_NOISE_ARTIFACT_IDS)
            rows = conn.execute(sql, sql_params).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, artifact_type, source_module, timestamp_utc, path, name, user, host, summary, raw_json, '' AS artifact_id, '' AS os_family FROM artifacts"
            ).fetchall()

        # Pre-descubrir usuarios principales del caso para atribuir artefactos globales (Wi-Fi / Safari / etc.)
        user_counts: Counter[str] = Counter()
        parsed_rows: list[tuple[Any, str, str, str, dict[str, Any]]] = []
        for r in rows:
            aid_int = int(r["id"])
            mod = (r["source_module"] or "").strip()
            atype = (r["artifact_type"] or "").strip()
            summary = r["summary"] or ""
            path = r["path"] or ""
            art_id = (r["artifact_id"] or "").strip()
            if not art_id:
                tag = extract_tag_from_summary(summary) or atype
                art_id = artifact_registry.resolve(mod, tag, r["os_family"] or "any").artifact_id
            if art_id in EXCLUDED_NOISE_ARTIFACT_IDS:
                continue
            try:
                raw = json.loads(r["raw_json"] or "{}")
            except Exception:
                raw = {}
            spec = artifact_registry.get(art_id)
            cat = raw.get("report_category") or (spec.category if spec else "Información del Sistema y Cuentas")
            sub = raw.get("sub_artifact") or (spec.artifact_type if spec else atype)

            u_cand = _normalize_user_name(r["user"] or raw.get("User") or "") or _extract_user_from_path(path)
            if u_cand and (not exclude_system_accounts or not _is_system_account(u_cand)):
                user_counts[u_cand] += 1

            artifact_records[aid_int] = {
                "id": aid_int,
                "timestamp_utc": r["timestamp_utc"] or "",
                "timestamp_madrid": _to_madrid_str(r["timestamp_utc"] or ""),
                "category": cat,
                "artifact_type": sub,
                "artifact_id": art_id,
                "logical_path": normalize_logical_path(path, r["os_family"] or "any"),
                "summary": summary,
                "email_id": aid_int if mod == "email_parser" else None,
            }
            parsed_rows.append((r, art_id, cat, sub, raw))

        primary_user = user_counts.most_common(1)[0][0] if user_counts else ""

        for r, art_id, _cat, _sub, raw in parsed_rows:
            aid_int = int(r["id"])
            mod = (r["source_module"] or "").strip().lower()
            path = r["path"] or ""
            name = (r["name"] or "").strip()
            summary = r["summary"] or ""

            row_user = _normalize_user_name(r["user"] or raw.get("User") or "") or _extract_user_from_path(path)
            if row_user and exclude_system_accounts and _is_system_account(row_user):
                row_user = ""

            # 1) Usuarios desde Cuentas de Usuario (Users / SAM / passwd)
            if art_id in ("macos_users", "win_sam_users", "linux_accounts"):
                u_acc = _normalize_user_name(name or r["user"] or raw.get("Name") or raw.get("User") or "")
                if u_acc and (not exclude_system_accounts or not _is_system_account(u_acc)):
                    uid = ensure_node("user", u_acc)
                    nodes[uid]["artifact_ids"].add(aid_int)

            # 2) Correos electrónicos (email_parser)
            elif mod == "email_parser" or art_id.startswith("cross_apple_mail") or art_id in (
                "cross_thunderbird", "cross_outlook_mail", "cross_eml_mbox"
            ):
                owner_user = _extract_user_from_path(path) or row_user or primary_user
                if owner_user and exclude_system_accounts and _is_system_account(owner_user):
                    owner_user = ""

                senders = _extract_emails_from_field(raw.get("from") or r["user"])
                recips = _extract_emails_from_field(raw.get("to")) + _extract_emails_from_field(raw.get("cc"))
                # Quitar duplicados conservando orden
                recips = list(dict.fromkeys(recips))

                owner_email = ""
                acct = str(raw.get("account") or "")
                acct_emails = _extract_emails_from_field(acct.replace("IMAP-", "").replace("POP-", ""))
                if acct_emails:
                    owner_email = acct_emails[0]
                elif senders and owner_user and owner_user.lower() in senders[0]:
                    owner_email = senders[0]

                if owner_user and owner_email:
                    u_nid = ensure_node("user", owner_user)
                    e_nid = ensure_node("email", owner_email)
                    add_edge(u_nid, e_nid, "USA CORREO", aid_int)

                for s_addr in senders:
                    s_nid = ensure_node("email", s_addr)
                    if owner_user and owner_user.lower() in s_addr and not owner_email:
                        u_nid = ensure_node("user", owner_user)
                        add_edge(u_nid, s_nid, "USA CORREO", aid_int)
                    for t_addr in recips:
                        if t_addr != s_addr:
                            t_nid = ensure_node("email", t_addr)
                            add_edge(s_nid, t_nid, "CORREO A", aid_int)
                            if owner_user and owner_user.lower() in t_addr:
                                u_nid = ensure_node("user", owner_user)
                                add_edge(u_nid, t_nid, "USA CORREO", aid_int)

                # Adjuntos de correo
                for att in (raw.get("attachments") or []):
                    att_name = att.get("filename") or att.get("name") if isinstance(att, dict) else str(att)
                    att_name = (att_name or "").strip()
                    if att_name:
                        f_nid = ensure_node("file", att_name)
                        if senders:
                            add_edge(ensure_node("email", senders[0]), f_nid, "ADJUNTO", aid_int)

                # IP de origen en cabeceras
                origin_ip = str(raw.get("origin_ip") or "").strip()
                if origin_ip and _is_external_public_ip(origin_ip) and senders:
                    ip_nid = ensure_node("network_device", f"IP: {origin_ip}")
                    add_edge(ensure_node("email", senders[0]), ip_nid, "CONECTÓ A", aid_int)

            # 3) Archivos Clave (Trash, RecentItems, Quarantine, LNK, JumpLists, Prefetch)
            elif art_id in _FILE_HIGH_VALUE_IDS:
                u_eff = row_user or primary_user
                if art_id in ("macos_trash", "win_recycle_bin", "linux_trash"):
                    fname = str(
                        raw.get("Original Name") or raw.get("Current Name") or raw.get("FileName") or name
                    ).strip()
                    if fname and fname != ".DS_Store" and u_eff:
                        add_edge(ensure_node("user", u_eff), ensure_node("file", fname), "ELIMINÓ", aid_int)

                elif art_id == "macos_quarantine":
                    data_url = str(raw.get("DataUrl") or raw.get("OriginUrl") or "").strip()
                    dom = _extract_root_domain(data_url)
                    dl_name = Path(urlparse(data_url).path).name if data_url else ""
                    if not dl_name:
                        dl_name = str(raw.get("OriginTitle") or "").strip()
                    if u_eff and dl_name and "." in dl_name:
                        add_edge(ensure_node("user", u_eff), ensure_node("file", dl_name), "DESCARGÓ", aid_int)
                    if u_eff and dom:
                        add_edge(ensure_node("user", u_eff), ensure_node("domain", dom), "VISITÓ", aid_int)
                    for s_addr in _extract_emails_from_field(raw.get("SenderAddress")):
                        if u_eff:
                            add_edge(ensure_node("user", u_eff), ensure_node("email", s_addr), "USA CORREO", aid_int)

                else:
                    # RecentItems, LNK, Jump Lists, Prefetch, Linux recent docs
                    item_type = str(raw.get("Type") or "").upper()
                    fname = str(raw.get("Name") or raw.get("TargetName") or name).strip()
                    if item_type in ("VOLUME", "SERVER"):
                        continue
                    if fname and u_eff:
                        add_edge(ensure_node("user", u_eff), ensure_node("file", fname), "ACCEDIÓ / RECIENTE", aid_int)

            # 4) Navegación Web (Firefox, Chromium, Safari) -> Dominios raíz
            elif art_id in _BROWSER_IDS:
                u_eff = row_user or primary_user
                url_val = str(raw.get("url") or raw.get("URL") or raw.get("host") or path or "").strip()
                dom = _extract_root_domain(url_val)
                if dom and u_eff:
                    add_edge(ensure_node("user", u_eff), ensure_node("domain", dom), "VISITÓ", aid_int)

            # 5) Redes Wi-Fi / USB / IPs de autenticación
            elif art_id in ("macos_wifi", "win_usb", "macos_usb_bluetooth", "linux_network_ssh", "linux_auth_logs", "win_evtx"):
                u_eff = row_user or primary_user
                if art_id == "macos_wifi":
                    ssid = str(raw.get("SSIDString") or raw.get("Name") or "").strip()
                    if ssid and u_eff:
                        add_edge(ensure_node("user", u_eff), ensure_node("network_device", f"Wi-Fi: {ssid}"), "CONECTÓ A", aid_int)
                elif art_id in ("win_usb", "macos_usb_bluetooth"):
                    dev = str(raw.get("DeviceName") or raw.get("FriendlyName") or name or summary[:60]).strip()
                    if dev and u_eff:
                        add_edge(ensure_node("user", u_eff), ensure_node("network_device", f"USB: {dev}"), "CONECTÓ A", aid_int)
                else:
                    # Windows evtxecmd: conectar usuario con host y/o IPs públicas
                    host_val = (r["host"] or "").strip().split(".")[0]
                    if mod == "evtxecmd" and row_user and host_val:
                        add_edge(ensure_node("user", row_user), ensure_node("network_device", f"Host: {host_val}"), "CONECTÓ A", aid_int)
                    for ip_m in _IPV4_RE.findall(summary):
                        if _is_external_public_ip(ip_m) and u_eff:
                            add_edge(ensure_node("user", u_eff), ensure_node("network_device", f"IP: {ip_m}"), "CONECTÓ A", aid_int)

            # 6) Windows: procesos ejecutados (appcompatcache), actividad (wxtcmd) y rutas MFT relevantes
            elif mod in ("appcompatcache", "pecmd", "wxtcmd", "mftecmd"):
                host_val = (r["host"] or "").strip().split(".")[0]
                actor_nid = (
                    ensure_node("user", row_user)
                    if row_user
                    else (ensure_node("network_device", f"Host: {host_val}") if host_val else (ensure_node("user", primary_user) if primary_user else ""))
                )
                if actor_nid:
                    if mod in ("appcompatcache", "pecmd"):
                        proc_name = Path(name or path).name.strip()
                        if proc_name:
                            add_edge(actor_nid, ensure_node("file", proc_name), "EJECUTÓ", aid_int)
                    elif mod == "wxtcmd":
                        act_name = (name or Path(path).name).strip()
                        if act_name:
                            add_edge(actor_nid, ensure_node("file", act_name), "ACCEDIÓ / RECIENTE", aid_int)
                    elif mod == "mftecmd":
                        fname = Path(name or path).name.strip()
                        if fname and any(fname.lower().endswith(ext) for ext in (".exe", ".ps1", ".bat", ".zip", ".pdf", ".docx", ".xlsx")):
                            add_edge(actor_nid, ensure_node("file", fname), "ACCEDIÓ / RECIENTE", aid_int)

    # Calcular grados
    degree_map: Counter[str] = Counter()
    for e in edges.values():
        degree_map[e["source"]] += 1
        degree_map[e["target"]] += 1

    for nid, n in nodes.items():
        n["degree"] = degree_map[nid]
        n["total_artifacts"] = len(n["artifact_ids"])

    return {
        "nodes": nodes,
        "edges": list(edges.values()),
        "artifact_records": artifact_records,
    }


def build_graph(
    case_db_path: Path,
    entity_types: list[str] | None = None,
    center_node_id: str = "",
    depth: int = 1,
    min_weight: int = 1,
    max_nodes: int = 120,
    exclude_system_accounts: bool = True,
    q: str = "",
    evidence_id: str | None = None,
) -> dict[str, Any]:
    raw_graph = _extract_graph_data(case_db_path, exclude_system_accounts=exclude_system_accounts, evidence_id=evidence_id)
    all_nodes = raw_graph["nodes"]
    all_edges = raw_graph["edges"]

    allowed_types = set(entity_types) if entity_types else {"user", "email", "file", "domain", "network_device"}
    q_low = (q or "").strip().lower()

    # Filtrar aristas por peso mínimo y tipos permitidos
    valid_edges = [
        e for e in all_edges
        if e["weight"] >= min_weight
        and all_nodes[e["source"]]["type"] in allowed_types
        and all_nodes[e["target"]]["type"] in allowed_types
    ]

    selected_ids: set[str]
    if center_node_id and center_node_id in all_nodes:
        frontier = {center_node_id}
        selected_ids = {center_node_id}
        for _ in range(max(1, min(depth, 2))):
            next_frontier: set[str] = set()
            for e in valid_edges:
                if e["source"] in frontier:
                    next_frontier.add(e["target"])
                if e["target"] in frontier:
                    next_frontier.add(e["source"])
            selected_ids.update(next_frontier)
            frontier = next_frontier
    else:
        # Vista global limpia: limitar dominios a los 15 más relevantes si no hay búsqueda/centro
        cand_nodes = [
            n for n in all_nodes.values()
            if n["type"] in allowed_types and (not q_low or q_low in n["label"].lower())
        ]
        cand_nodes.sort(key=lambda x: (x["degree"], x["total_artifacts"]), reverse=True)
        if not q_low:
            non_domains = [n for n in cand_nodes if n["type"] != "domain"]
            top_domains = [n for n in cand_nodes if n["type"] == "domain"][:15]
            combined = non_domains + top_domains
            combined.sort(key=lambda x: (x["type"] != "user", -x["degree"], -x["total_artifacts"]))
            selected_ids = {n["id"] for n in combined[:max(1, max_nodes)]}
        else:
            selected_ids = {n["id"] for n in cand_nodes[:max(1, max_nodes)]}

    if q_low and center_node_id:
        selected_ids = {
            nid for nid in selected_ids
            if nid == center_node_id or q_low in all_nodes[nid]["label"].lower()
        }

    final_edges = [
        {
            "id": e["id"],
            "source": e["source"],
            "target": e["target"],
            "relation_type": e["relation_type"],
            "weight": e["weight"],
            "artifact_count": len(e["artifact_ids"]),
        }
        for e in valid_edges
        if e["source"] in selected_ids and e["target"] in selected_ids
    ]

    # Si hay búsqueda q sin center_node, incluir vecinos directos de los nodos que hicieron match para mostrar conexiones
    final_nodes = []
    by_type: Counter[str] = Counter()
    for nid in selected_ids:
        n = all_nodes[nid]
        by_type[n["type"]] += 1
        final_nodes.append({
            "id": n["id"],
            "label": n["label"],
            "type": n["type"],
            "degree": n["degree"],
            "total_artifacts": n["total_artifacts"],
        })

    return {
        "nodes": final_nodes,
        "edges": final_edges,
        "stats": {
            "total_nodes": len(final_nodes),
            "total_edges": len(final_edges),
            "by_type": dict(by_type),
        },
    }


def list_entities(
    case_db_path: Path,
    entity_types: list[str] | None = None,
    exclude_system_accounts: bool = True,
    q: str = "",
    limit: int = 100,
    evidence_id: str | None = None,
) -> dict[str, Any]:
    raw_graph = _extract_graph_data(case_db_path, exclude_system_accounts=exclude_system_accounts, evidence_id=evidence_id)
    allowed = set(entity_types) if entity_types else {"user", "email", "file", "domain", "network_device"}
    q_low = (q or "").strip().lower()

    items = [
        {
            "id": n["id"],
            "label": n["label"],
            "type": n["type"],
            "degree": n["degree"],
            "total_artifacts": n["total_artifacts"],
        }
        for n in raw_graph["nodes"].values()
        if n["type"] in allowed and (not q_low or q_low in n["label"].lower())
    ]
    items.sort(key=lambda x: (x["degree"], x["total_artifacts"]), reverse=True)

    counts_by_type: Counter[str] = Counter()
    for n in raw_graph["nodes"].values():
        counts_by_type[n["type"]] += 1

    return {
        "entities": items[:limit],
        "total": len(items),
        "counts_by_type": dict(counts_by_type),
    }


def get_node_details(
    case_db_path: Path,
    node_id: str,
    exclude_system_accounts: bool = True,
    page: int = 1,
    page_size: int = 50,
    evidence_id: str | None = None,
) -> dict[str, Any] | None:
    raw_graph = _extract_graph_data(case_db_path, exclude_system_accounts=exclude_system_accounts, evidence_id=evidence_id)
    node = raw_graph["nodes"].get(node_id)
    if not node:
        return None

    neighbors_by_rel: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in raw_graph["edges"]:
        if e["source"] == node_id:
            other = raw_graph["nodes"][e["target"]]
            neighbors_by_rel[e["relation_type"]].append({
                "id": other["id"],
                "label": other["label"],
                "type": other["type"],
                "weight": e["weight"],
                "direction": "outgoing",
            })
        elif e["target"] == node_id:
            other = raw_graph["nodes"][e["source"]]
            neighbors_by_rel[e["relation_type"]].append({
                "id": other["id"],
                "label": other["label"],
                "type": other["type"],
                "weight": e["weight"],
                "direction": "incoming",
            })

    for rel_list in neighbors_by_rel.values():
        rel_list.sort(key=lambda x: x["weight"], reverse=True)

    aids = sorted(node["artifact_ids"], reverse=True)
    start = max(0, (page - 1) * page_size)
    end = start + page_size
    evidences = [
        raw_graph["artifact_records"][aid]
        for aid in aids[start:end]
        if aid in raw_graph["artifact_records"]
    ]

    return {
        "node": {
            "id": node["id"],
            "label": node["label"],
            "type": node["type"],
            "degree": node["degree"],
            "total_artifacts": node["total_artifacts"],
        },
        "neighbors_by_relation": dict(neighbors_by_rel),
        "evidences": evidences,
        "total_evidences": len(aids),
        "page": page,
        "page_size": page_size,
    }


def get_edge_details(
    case_db_path: Path,
    edge_id: str,
    exclude_system_accounts: bool = True,
    page: int = 1,
    page_size: int = 50,
    evidence_id: str | None = None,
) -> dict[str, Any] | None:
    raw_graph = _extract_graph_data(case_db_path, exclude_system_accounts=exclude_system_accounts, evidence_id=evidence_id)
    target_edge = next((e for e in raw_graph["edges"] if e["id"] == edge_id), None)
    if not target_edge:
        return None
    src = raw_graph["nodes"][target_edge["source"]]
    dst = raw_graph["nodes"][target_edge["target"]]
    aids = sorted(target_edge["artifact_ids"], reverse=True)
    start = max(0, (page - 1) * page_size)
    end = start + page_size
    evidences = [
        raw_graph["artifact_records"][aid]
        for aid in aids[start:end]
        if aid in raw_graph["artifact_records"]
    ]
    return {
        "edge": {
            "id": target_edge["id"],
            "relation_type": target_edge["relation_type"],
            "weight": target_edge["weight"],
            "source": {"id": src["id"], "label": src["label"], "type": src["type"]},
            "target": {"id": dst["id"], "label": dst["label"], "type": dst["type"]},
        },
        "evidences": evidences,
        "total_evidences": len(aids),
        "page": page,
        "page_size": page_size,
    }
