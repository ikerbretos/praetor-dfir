"""Motor Universal de Forense de Correo Electrónico.

Soporta detección por firma binaria (magic bytes) y estructura —independiente de la extensión— para:
- Outlook Windows: PST / OST (ANSI y Unicode) vía pypff, readpst o pffexport; MSG vía extract_msg.
- Outlook macOS: OLM (nativo, sin dependencias).
- Thunderbird / SeaMonkey / Eudora / genéricos: MBOX (incluyendo X-Mozilla-Status).
- Apple Mail: EMLX y .partial.emlx (incluyendo flags plist).
- Linux / Postfix / Dovecot / KMail / Mutt: Maildir (incluyendo flags de estado en nombre).
- Estándar RFC-822 / MIME: EML (con o sin extensión).
- Detección y reporte de contenedores heredados: Outlook Express (.dbx), Lotus Notes (.nsf), TNEF (winmail.dat).
"""

from __future__ import annotations

from datetime import datetime, timezone
import email
from email import policy
from email.message import EmailMessage, Message
from email.utils import getaddresses, parsedate_to_datetime
import hashlib
import html
import logging
import mailbox
import mimetypes
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
from typing import Any, Callable
import xml.etree.ElementTree as ET
import zipfile

logger = logging.getLogger(__name__)

SUSPICIOUS_EXTS = {
    ".exe", ".js", ".jse", ".vbs", ".vbe", ".ps1", ".bat", ".scr", ".hta",
    ".cmd", ".com", ".pif", ".msi", ".dll", ".jar", ".lnk", ".iso", ".img",
    ".zip", ".rar", ".7z", ".cab", ".docm", ".xlsm", ".pptm",
}

# Extensiones binarias/sistema que nunca son correos (acelera el escaneo en imágenes E01 extraídas)
SKIP_EXTS = {
    ".msf", ".sqlite", ".sqlite-wal", ".sqlite-shm", ".db-wal", ".db-shm",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svg", ".tif", ".tiff",
    ".mp3", ".mp4", ".mov", ".avi", ".mkv", ".wav", ".flac", ".ogg",
    ".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods",
    ".exe", ".dll", ".so", ".dylib", ".sys", ".bin", ".o", ".pyc", ".class",
    ".ttf", ".otf", ".woff", ".woff2", ".css", ".map", ".evtx", ".reg",
}

IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
RFC822_HEADER_RE = re.compile(
    rb"^(?:Return-Path|Delivered-To|Received|From|To|Cc|Date|Subject|Message-ID|MIME-Version|Content-Type|X-Mozilla-Status)\s*:",
    re.IGNORECASE | re.MULTILINE,
)
EMLX_LEN_RE = re.compile(rb"^\s*(\d{1,10})\r?\n")

# Firmas binarias (magic bytes)
MAGIC_PST = b"!BDN"
MAGIC_OLE2 = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
MAGIC_ZIP = b"PK\x03\x04"
MAGIC_DBX = b"\xcf\xad\x12\xfe"
MAGIC_NSF = b"\x1a\x00\x00\x04\x00\x00"
MAGIC_TNEF = b"\x78\x9f\x3e\x22"


# ---------------------------------------------------------------------------
# Utilidades de rutas, fechas, texto y saneamiento
# ---------------------------------------------------------------------------

def _logical_evidence_path(full_path: str) -> str:
    norm = (full_path or "").replace("\\", "/")
    m = re.search(r"/extracted/[^/]+(/.*)$", norm, re.IGNORECASE)
    return m.group(1) if m else norm


def _extract_user_from_path(full_path: str) -> str:
    norm = (full_path or "").replace("\\", "/")
    m = re.search(r"/(?:Users|home|Documents and Settings)/([^/]+)/", norm, re.IGNORECASE)
    if m:
        return m.group(1)
    if "/private/var/root/" in norm.lower() or "/root/" in norm.lower():
        return "root"
    return "Sistema"


def _extract_apple_mail_account_folder(emlx_path: Path) -> tuple[str, str]:
    parts = list(emlx_path.parts)
    folder_name = "Inbox"
    account_name = _extract_user_from_path(str(emlx_path))
    for i, part in enumerate(parts):
        if part.lower().endswith(".mbox"):
            folder_name = part[:-5] or "Inbox"
            if i > 0 and not re.match(r"^v\d+$", parts[i - 1], re.IGNORECASE):
                account_name = parts[i - 1]
            break
    return account_name, folder_name


def _strip_html(raw_html: str) -> str:
    txt = re.sub(r"<(head|script|style)[^>]*>.*?</\1>", " ", raw_html, flags=re.DOTALL | re.IGNORECASE)
    txt = re.sub(r"<[^>]+>", " ", txt)
    return re.sub(r"\s+", " ", html.unescape(txt)).strip()


def _parse_date_utc(raw_date: Any) -> str | None:
    if not raw_date:
        return None
    if isinstance(raw_date, datetime):
        dt = raw_date if raw_date.tzinfo else raw_date.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    s = str(raw_date).strip()
    if not s:
        return None
    try:
        dt = parsedate_to_datetime(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    except Exception:
        pass
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    except Exception:
        return None


def _domain_of(addr_str: str) -> str:
    addrs = getaddresses([addr_str or ""])
    for _name, addr in addrs:
        if "@" in addr:
            return addr.split("@", 1)[1].strip().lower()
    return ""


def _safe_filename(name: str, fallback: str = "adjunto.bin") -> str:
    base = Path(name or fallback).name
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", base).lstrip(".")
    return cleaned[:120] or fallback


def _is_private_ip(ip: str) -> bool:
    return ip.startswith(("127.", "0.", "10.", "192.168.", "169.254.")) or bool(
        re.match(r"^172\.(?:1[6-9]|2\d|3[0-1])\.", ip)
    )


# ---------------------------------------------------------------------------
# Motor de detección de formato por firma binaria (Magic Bytes + Heurística)
# ---------------------------------------------------------------------------

def detect_email_format(path: Path) -> str | None:
    """Identifica el formato real de correo inspeccionando la cabecera binaria."""
    ext = path.suffix.lower()
    name_low = path.name.lower()

    if ext in SKIP_EXTS:
        return None

    try:
        size = path.stat().st_size
        if size < 32:
            return None
        with path.open("rb") as f:
            head = f.read(4096)
    except OSError:
        return None

    # 1. Outlook PST / OST (ANSI y Unicode)
    if head.startswith(MAGIC_PST):
        return "pst_ost"

    # 2. Contenedores heredados / propietarios conocidos (para reporte forense)
    if head.startswith(MAGIC_DBX):
        return "outlook_express_dbx"
    if head.startswith(MAGIC_NSF):
        return "lotus_notes_nsf"
    if head.startswith(MAGIC_TNEF):
        return "tnef_winmail"

    # 3. Outlook MSG (OLE2 Compound File + marcadores MAPI)
    if head.startswith(MAGIC_OLE2):
        if ext == ".msg":
            return "outlook_msg"
        # Inspeccionar si un archivo sin extensión o renombrado es un MSG
        try:
            with path.open("rb") as f:
                sample = f.read(65536)
            if b"_\x00_\x00s\x00u\x00b\x00s\x00t\x00g\x001\x00.\x000\x00_" in sample or b"__substg1.0_" in sample:
                return "outlook_msg"
        except OSError:
            pass
        return None

    # 4. Outlook para Mac (.olm = archivo ZIP con Accounts/.../message_*.xml)
    if head.startswith(MAGIC_ZIP) and (ext == ".olm" or ext == ""):
        try:
            with zipfile.ZipFile(path, "r") as zf:
                names = zf.namelist()[:50]
                if any("accounts/" in n.lower() and n.lower().endswith(".xml") for n in names) or any(
                    "message_" in n.lower() and n.lower().endswith(".xml") for n in names
                ):
                    return "outlook_olm"
        except Exception:
            pass
        return None

    # 5. MBOX (Thunderbird, Apple Mail, Eudora, Postfix, sin extensión o con .mbox)
    if head.startswith(b"From "):
        first_nl = head.find(b"\n")
        if first_nl != -1:
            after_from = head[first_nl + 1 :]
            if len(RFC822_HEADER_RE.findall(after_from)) >= 2:
                return "mbox"

    # 6. Apple Mail EMLX / .partial.emlx (longitud en bytes en la primera línea + cabeceras RFC-822)
    m_len = EMLX_LEN_RE.match(head)
    if m_len:
        after_len = head[m_len.end() :]
        if len(RFC822_HEADER_RE.findall(after_len)) >= 2:
            return "apple_emlx"

    # 7. Maildir o EML suelto (con o sin extensión)
    # Descartar binarios con bytes nulos en cabecera
    if b"\x00" not in head[:512]:
        hdr_hits = RFC822_HEADER_RE.findall(head[:2048])
        if len(hdr_hits) >= 2:
            parent_low = path.parent.name.lower()
            if parent_low in ("cur", "new", "tmp") and ext != ".eml":
                return "maildir"
            if ext == ".eml" or ext == "" or name_low.endswith(".rfc822"):
                return "eml"

    return None


# ---------------------------------------------------------------------------
# Análisis forense de cabeceras, adjuntos y construcción de artefacto
# ---------------------------------------------------------------------------

def _analyze_headers(msg: Message) -> dict[str, Any]:
    received_list = msg.get_all("Received", []) or []
    ips: list[str] = []
    for rec in received_list:
        for ip in IP_RE.findall(str(rec)):
            if not ip.startswith(("127.", "0.")) and ip not in ips:
                ips.append(ip)

    x_orig = str(msg.get("X-Originating-IP", "") or "")
    x_orig_ips = [ip for ip in IP_RE.findall(x_orig) if not ip.startswith(("127.", "0."))]
    for ip in reversed(x_orig_ips):
        if ip not in ips:
            ips.insert(0, ip)

    # La IP de origen real suele ser X-Originating-IP o la última IP pública en la cadena Received
    public_ips = [ip for ip in ips if not _is_private_ip(ip)]
    if x_orig_ips:
        origin_ip = x_orig_ips[0]
    elif public_ips:
        origin_ip = public_ips[-1]
    elif ips:
        origin_ip = ips[-1]
    else:
        origin_ip = "N/D"

    auth_res = " ".join(str(x) for x in (msg.get_all("Authentication-Results", []) or [])).lower()
    rec_spf = str(msg.get("Received-SPF", "") or "").lower()
    dkim_sig = str(msg.get("DKIM-Signature", "") or "")

    spf_status = "none"
    if "fail" in rec_spf or "spf=fail" in auth_res or "spf=softfail" in auth_res:
        spf_status = "fail"
    elif "pass" in rec_spf or "spf=pass" in auth_res:
        spf_status = "pass"

    dkim_status = "none"
    if "dkim=fail" in auth_res:
        dkim_status = "fail"
    elif "dkim=pass" in auth_res or dkim_sig:
        dkim_status = "pass"

    dmarc_status = "none"
    if "dmarc=fail" in auth_res:
        dmarc_status = "fail"
    elif "dmarc=pass" in auth_res:
        dmarc_status = "pass"

    from_hdr = str(msg.get("From", "") or "")
    ret_path = str(msg.get("Return-Path", "") or "")
    reply_to = str(msg.get("Reply-To", "") or "")
    from_dom = _domain_of(from_hdr)
    ret_dom = _domain_of(ret_path)
    rep_dom = _domain_of(reply_to)

    spoofing_alert = False
    spoof_severity = "info"
    spoof_reason = ""
    if "fail" in (spf_status, dkim_status, dmarc_status):
        spoofing_alert = True
        spoof_severity = "high"
        spoof_reason = f"Autenticación fallida (SPF={spf_status}, DKIM={dkim_status}, DMARC={dmarc_status})"
    elif from_dom and ((ret_dom and ret_dom != from_dom) or (rep_dom and rep_dom != from_dom)):
        spoofing_alert = True
        spoof_severity = "medium"
        spoof_reason = f"Discrepancia de dominio From ({from_dom}) vs Return-Path/Reply-To ({ret_dom or rep_dom})"

    raw_headers: dict[str, Any] = {}
    for k, v in msg.items():
        if k in raw_headers:
            if isinstance(raw_headers[k], list):
                raw_headers[k].append(str(v))
            else:
                raw_headers[k] = [raw_headers[k], str(v)]
        else:
            raw_headers[k] = str(v)

    return {
        "origin_ip": origin_ip,
        "ip_chain": ips,
        "spf": spf_status,
        "dkim": dkim_status,
        "dmarc": dmarc_status,
        "spoofing_alert": spoofing_alert,
        "spoof_severity": spoof_severity,
        "spoof_reason": spoof_reason,
        "raw_headers": raw_headers,
    }


def _save_attachment_bytes(
    raw_bytes: bytes,
    orig_name: str,
    ctype: str,
    attach_dir: Path,
    msg_id: str,
    idx: int,
) -> tuple[dict[str, Any], bool]:
    attach_dir.mkdir(parents=True, exist_ok=True)
    safe_name = _safe_filename(orig_name, f"adjunto_{idx}.bin")
    uniq = hashlib.sha256(f"{msg_id}|{idx}|{orig_name}".encode("utf-8", errors="replace")).hexdigest()[:12]
    dest = attach_dir / f"{uniq}_{safe_name}"
    dest.write_bytes(raw_bytes)

    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    md5 = hashlib.md5(raw_bytes).hexdigest()
    ext = Path(safe_name).suffix.lower()
    suffixes = [s.lower() for s in Path(safe_name).suffixes]
    is_susp = ext in SUSPICIOUS_EXTS or (len(suffixes) >= 2 and suffixes[-1] in SUSPICIOUS_EXTS)

    expected_mime = mimetypes.guess_type(safe_name)[0] or ""
    mime_mismatch = bool(
        ctype
        and expected_mime
        and ctype != expected_mime
        and ctype != "application/octet-stream"
        and not (ctype == "image/jpeg" and ext in (".jpg", ".jpeg"))
    )

    meta = {
        "filename": orig_name,
        "saved_path": str(dest),
        "size_bytes": len(raw_bytes),
        "sha256": sha256,
        "md5": md5,
        "mime_type": ctype or expected_mime or "application/octet-stream",
        "extension": ext,
        "suspicious": is_susp,
        "mime_mismatch": mime_mismatch,
        "expected_mime": expected_mime,
        "parent_message_id": msg_id,
    }
    return meta, is_susp


def _extract_body_and_attachments(
    msg: Message,
    attach_dir: Path,
    msg_id: str,
) -> tuple[str, str, list[dict[str, Any]], bool]:
    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict[str, Any]] = []
    suspicious_attach = False

    for part in msg.walk():
        if part.is_multipart():
            continue
        disp = str(part.get_content_disposition() or "").lower()
        fname = part.get_filename()
        ctype = (part.get_content_type() or "").lower()

        if fname or disp == "attachment":
            raw_bytes = part.get_payload(decode=True) or b""
            orig_name = fname or f"adjunto_{len(attachments) + 1}{mimetypes.guess_extension(ctype) or '.bin'}"
            meta, is_susp = _save_attachment_bytes(raw_bytes, orig_name, ctype, attach_dir, msg_id, len(attachments) + 1)
            attachments.append(meta)
            if is_susp:
                suspicious_attach = True
        elif ctype == "text/plain":
            try:
                plain_parts.append(str(part.get_content()))
            except Exception:
                payload = part.get_payload(decode=True) or b""
                plain_parts.append(payload.decode("utf-8", errors="replace"))
        elif ctype == "text/html":
            try:
                html_parts.append(str(part.get_content()))
            except Exception:
                payload = part.get_payload(decode=True) or b""
                html_parts.append(payload.decode("utf-8", errors="replace"))

    html_full = "\n".join(html_parts).strip()
    body = "\n".join(plain_parts).strip()
    if not body and html_full:
        body = _strip_html(html_full)
    return body, html_full, attachments, suspicious_attach


def _build_email_artifact(
    msg: Message,
    source_path: str,
    client_name: str,
    folder_name: str,
    attach_dir: Path,
    extra_deleted: bool = False,
    apple_flags: dict[str, bool] | None = None,
    account_name: str = "",
    extra_attachments: list[dict[str, Any]] | None = None,
    extra_suspicious_attach: bool = False,
    override_ts_utc: str | None = None,
    detected_format: str = "",
    extra_html_body: str = "",
) -> dict[str, Any]:
    msg_id = str(msg.get("Message-ID", "") or "").strip()
    in_reply_to = str(msg.get("In-Reply-To", "") or "").strip()
    references = str(msg.get("References", "") or "").strip()
    from_val = str(msg.get("From", "") or "").strip()
    to_val = str(msg.get("To", "") or "").strip()
    cc_val = str(msg.get("CC", "") or "").strip()
    bcc_val = str(msg.get("BCC", "") or "").strip()
    subject = str(msg.get("Subject", "(Sin asunto)") or "(Sin asunto)").strip()
    raw_date = str(msg.get("Date", "") or "").strip()
    ts_utc = _parse_date_utc(raw_date) or override_ts_utc
    mailer = str(msg.get("User-Agent", "") or msg.get("X-Mailer", "") or "").strip()

    is_deleted = extra_deleted or any(
        k in folder_name.lower() for k in ("trash", "deleted", "eliminados", "papelera", "recoverable", "orphans")
    )
    moz_status = str(msg.get("X-Mozilla-Status", "") or "").strip()
    if moz_status:
        try:
            if int(moz_status, 16) & 0x0008:
                is_deleted = True
        except ValueError:
            pass

    hdr_info = _analyze_headers(msg)
    body, mime_html, attachments, susp_attach = _extract_body_and_attachments(msg, attach_dir, msg_id or subject)
    body_html = extra_html_body.strip() or mime_html
    if extra_attachments:
        attachments.extend(extra_attachments)
    susp_attach = susp_attach or extra_suspicious_attach

    body_sha = hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()
    fp = hashlib.sha256(f"{msg_id}|{ts_utc or ''}|{from_val}|{subject}|{body_sha}".encode("utf-8", errors="replace")).hexdigest()

    state_lbl = "ELIMINADO" if is_deleted else ("SPOOFING" if hdr_info["spoofing_alert"] else "ACTIVO")
    severity = (
        "high"
        if (is_deleted or susp_attach or hdr_info["spoof_severity"] == "high")
        else ("medium" if hdr_info["spoof_severity"] == "medium" else "info")
    )
    auth_lbl = f"SPF:{hdr_info['spf']}/DKIM:{hdr_info['dkim']}"
    summary = (
        f"[{client_name} | {folder_name} | {state_lbl}] "
        f"De: {from_val[:60]} -> Para: {to_val[:60]} | Asunto: {subject[:80]} | "
        f"Adjuntos: {len(attachments)} | IP Origen: {hdr_info['origin_ip']} | Auth: {auth_lbl}"
    )

    return {
        "artifact_type": "email_message",
        "source_module": "email_parser",
        "timestamp_utc": ts_utc,
        "path": _logical_evidence_path(source_path),
        "name": subject[:180],
        "user": from_val[:120],
        "severity": severity,
        "summary": summary[:400],
        "raw": {
            "report_category": "Correo y Comunicaciones",
            "client": client_name,
            "detected_format": detected_format,
            "account": account_name or _extract_user_from_path(source_path),
            "folder": folder_name,
            "message_id": msg_id,
            "in_reply_to": in_reply_to,
            "references": references,
            "from": from_val,
            "to": to_val,
            "cc": cc_val,
            "bcc": bcc_val,
            "subject": subject,
            "raw_date": raw_date,
            "mailer": mailer,
            "is_deleted": is_deleted,
            "x_mozilla_status": moz_status,
            "apple_flags": apple_flags or {},
            "origin_ip": hdr_info["origin_ip"],
            "ip_chain": hdr_info["ip_chain"],
            "spf": hdr_info["spf"],
            "dkim": hdr_info["dkim"],
            "dmarc": hdr_info["dmarc"],
            "spoofing_alert": hdr_info["spoofing_alert"],
            "spoof_reason": hdr_info["spoof_reason"],
            "attachments": attachments,
            "body_excerpt": body[:20000],
            "body_html": body_html[:100000] if body_html else "",
            "email_fingerprint": fp,
            "raw_headers": hdr_info["raw_headers"],
        },
    }


# ---------------------------------------------------------------------------
# Parsers especializados por formato
# ---------------------------------------------------------------------------

def _apply_raw_transport_headers(target_msg: EmailMessage, raw_headers_str: str) -> None:
    """Inyecta cabeceras de transporte completas (Received, SPF, DKIM, etc.) en un EmailMessage."""
    if not raw_headers_str or not raw_headers_str.strip():
        return
    try:
        parsed = email.message_from_string(raw_headers_str, policy=policy.default)
        for k, v in parsed.items():
            # Evitar duplicar cabeceras únicas si ya existen; preservar todos los Received y Authentication-Results
            if k.lower() in ("received", "authentication-results", "received-spf", "dkim-signature"):
                target_msg.add_header(k, str(v))
            elif k not in target_msg:
                target_msg[k] = str(v)
    except Exception:
        pass


def parse_emlx_file(emlx_path: Path, attach_dir: Path) -> dict[str, Any] | None:
    raw = emlx_path.read_bytes()
    m_len = EMLX_LEN_RE.match(raw)
    if not m_len:
        return None
    byte_len = int(m_len.group(1))
    start = m_len.end()
    msg_bytes = raw[start : start + byte_len]
    plist_bytes = raw[start + byte_len :].strip()

    msg = email.message_from_bytes(msg_bytes, policy=policy.default)
    apple_flags: dict[str, bool] = {}
    is_deleted = False
    if plist_bytes.startswith(b"<?xml") or b"<plist" in plist_bytes:
        try:
            pl = plistlib.loads(plist_bytes)
            flags_int = int(pl.get("flags", 0) or 0)
            apple_flags = {
                "read": bool(flags_int & 0x01),
                "deleted": bool(flags_int & 0x02),
                "replied": bool(flags_int & 0x04),
                "flagged": bool(flags_int & 0x10),
                "forwarded": bool(flags_int & 0x100),
            }
            is_deleted = apple_flags["deleted"]
        except Exception:
            pass

    account_name, folder_name = _extract_apple_mail_account_folder(emlx_path)
    return _build_email_artifact(
        msg,
        source_path=str(emlx_path),
        client_name="Apple Mail",
        folder_name=folder_name,
        attach_dir=attach_dir,
        extra_deleted=is_deleted,
        apple_flags=apple_flags,
        account_name=account_name,
        detected_format="apple_emlx",
    )


def parse_msg_file(msg_path: Path, attach_dir: Path, warnings: list[str]) -> dict[str, Any] | None:
    try:
        import extract_msg  # type: ignore
    except ImportError:
        warn = f"Falta 'extract-msg' (pip install extract-msg) para parsear MSG: {msg_path.name}"
        if warn not in warnings:
            warnings.append(warn)
        return None

    m = extract_msg.openMsg(str(msg_path))
    try:
        eml_msg = EmailMessage()
        # 1. Preservar cabeceras de transporte originales (Received, SPF, DKIM, IP origen)
        raw_hdr = getattr(m, "header", None)
        if raw_hdr:
            _apply_raw_transport_headers(eml_msg, str(raw_hdr))

        # 2. Completar cabeceras base si faltan
        defaults = {
            "From": str(getattr(m, "sender", "") or ""),
            "To": str(getattr(m, "to", "") or ""),
            "CC": str(getattr(m, "cc", "") or ""),
            "BCC": str(getattr(m, "bcc", "") or ""),
            "Subject": str(getattr(m, "subject", "(Sin asunto)") or "(Sin asunto)"),
            "Date": str(getattr(m, "date", "") or ""),
            "Message-ID": str(getattr(m, "messageId", "") or ""),
        }
        for k, v in defaults.items():
            if v and k not in eml_msg:
                eml_msg[k] = v

        raw_html = getattr(m, "htmlBody", b"") or b""
        if isinstance(raw_html, bytes):
            raw_html = raw_html.decode("utf-8", errors="replace")
        html_str = str(raw_html or "")
        body_txt = str(getattr(m, "body", "") or "")
        if not body_txt and html_str:
            body_txt = _strip_html(html_str)
        eml_msg.set_content(body_txt)

        # 3. Extraer y hashear todos los adjuntos del .msg
        extra_attachments: list[dict[str, Any]] = []
        extra_susp = False
        msg_id = str(eml_msg.get("Message-ID", "") or msg_path.name)
        for idx, att in enumerate(getattr(m, "attachments", []) or [], start=1):
            try:
                att_data = getattr(att, "data", None)
                if not isinstance(att_data, (bytes, bytearray)):
                    continue
                att_name = (
                    getattr(att, "longFilename", None)
                    or getattr(att, "shortFilename", None)
                    or f"adjunto_{idx}.bin"
                )
                att_mime = mimetypes.guess_type(str(att_name))[0] or "application/octet-stream"
                meta, is_susp = _save_attachment_bytes(bytes(att_data), str(att_name), att_mime, attach_dir, msg_id, idx)
                extra_attachments.append(meta)
                if is_susp:
                    extra_susp = True
            except Exception as exc:
                logger.debug("Error extrayendo adjunto %s en %s: %s", idx, msg_path.name, exc)
                continue

        return _build_email_artifact(
            eml_msg,
            source_path=str(msg_path),
            client_name="Outlook MSG",
            folder_name=msg_path.parent.name,
            attach_dir=attach_dir,
            extra_attachments=extra_attachments,
            extra_suspicious_attach=extra_susp,
            detected_format="outlook_msg",
            extra_html_body=html_str,
        )
    finally:
        m.close()


def _decode_pypff_text(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, (bytes, bytearray)):
        for enc in ("utf-8", "cp1252", "latin-1"):
            try:
                return bytes(val).decode(enc)
            except UnicodeDecodeError:
                continue
        return bytes(val).decode("utf-8", errors="replace")
    return str(val)


def _clean_pst_folder_path(raw_path: str) -> str:
    p = (raw_path or "").strip("/")
    for prefix in (
        "Top of Personal Folders/",
        "Top of Outlook data file/",
        "IPM_SUBTREE/",
    ):
        if p.lower().startswith(prefix.lower()):
            p = p[len(prefix) :]
    if p.lower() in ("top of personal folders", "top of outlook data file", "ipm_subtree", ""):
        return "Root"
    return p


def _extract_pypff_attachment_name(att: Any, idx: int) -> str:
    for getter_name in ("get_long_filename", "get_filename", "get_name"):
        fn = getattr(att, getter_name, None)
        if callable(fn):
            try:
                val = fn()
                if val:
                    return _decode_pypff_text(val).strip()
            except Exception:
                pass
    for attr_name in ("long_filename", "filename", "name"):
        val = getattr(att, attr_name, None)
        if val:
            return _decode_pypff_text(val).strip()
    return f"adjunto_{idx + 1}.bin"


def _read_pypff_attachment_bytes(att: Any) -> bytes:
    size = int(att.get_size() or 0)
    if size <= 0:
        return b""
    seek_fn = getattr(att, "seek_offset", None)
    if callable(seek_fn):
        try:
            seek_fn(0, 0)
        except Exception:
            pass
    chunks: list[bytes] = []
    remaining = size
    chunk_cap = 1024 * 1024
    while remaining > 0:
        buf = att.read_buffer(min(chunk_cap, remaining))
        if not buf:
            break
        chunks.append(bytes(buf))
        remaining -= len(buf)
    return b"".join(chunks)


def _extract_pypff_recipients(pm: Any) -> str:
    recs = getattr(pm, "recipients", None)
    if not recs:
        return ""
    found: list[str] = []
    try:
        for r in recs:
            addr = _decode_pypff_text(getattr(r, "email_address", None) or getattr(r, "address", None) or "").strip()
            name = _decode_pypff_text(getattr(r, "display_name", None) or getattr(r, "name", None) or "").strip()
            if addr:
                found.append(f"{name} <{addr}>" if name and name != addr else addr)
            elif name:
                found.append(name)
    except Exception:
        pass
    return ", ".join(found)


def _parse_pst_with_pypff(
    pst_path: Path,
    attach_dir: Path,
    max_messages: int,
    warnings: list[str] | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> list[dict[str, Any]]:
    """Parser nativo de PST/OST usando pypff.file() con recorrido recursivo y tolerancia a fallos."""
    import pypff  # type: ignore

    results: list[dict[str, Any]] = []
    warn_list = warnings if warnings is not None else []
    pst_file = pypff.file()
    pst_file.open(str(pst_path))

    def _notify(msg: str) -> None:
        if progress_cb:
            try:
                progress_cb(msg)
            except Exception:
                pass

    def _warn(msg: str) -> None:
        logger.warning(msg)
        warn_list.append(msg)
        _notify(f"[AVISO] {msg}")

    def _walk_folder(folder: Any, folder_path: str) -> None:
        if len(results) >= max_messages:
            return
        folder_label = _clean_pst_folder_path(folder_path)
        try:
            num_msgs = int(folder.get_number_of_sub_messages() or 0)
        except Exception as exc:
            _warn(f"No se pudo leer conteo de mensajes en carpeta '{folder_label}' ({pst_path.name}): {exc}")
            num_msgs = 0

        folder_parsed = 0
        for i in range(num_msgs):
            if len(results) >= max_messages:
                break
            try:
                pm = folder.get_sub_message(i)
                eml_msg = EmailMessage()
                transport_hdrs = _decode_pypff_text(pm.get_transport_headers())
                if transport_hdrs:
                    _apply_raw_transport_headers(eml_msg, transport_hdrs)

                sender = _decode_pypff_text(pm.get_sender_name()).strip()
                subject = _decode_pypff_text(pm.get_subject()).strip() or "(Sin asunto)"
                delivery_time = pm.get_delivery_time()
                submit_time = pm.get_client_submit_time()
                creation_time = pm.get_creation_time() if hasattr(pm, "get_creation_time") else None
                msg_dt = delivery_time or submit_time or creation_time

                if sender and "From" not in eml_msg:
                    eml_msg["From"] = sender
                if "To" not in eml_msg:
                    rec_str = _extract_pypff_recipients(pm)
                    if rec_str:
                        eml_msg["To"] = rec_str
                if subject and "Subject" not in eml_msg:
                    eml_msg["Subject"] = subject
                if msg_dt and "Date" not in eml_msg:
                    eml_msg["Date"] = str(msg_dt)

                plain_body = _decode_pypff_text(pm.get_plain_text_body()).strip()
                html_body = _decode_pypff_text(pm.get_html_body()).strip()
                text_content = plain_body or (_strip_html(html_body) if html_body else "")
                eml_msg.set_content(text_content)

                extra_attachments: list[dict[str, Any]] = []
                extra_susp = False
                msg_id = str(eml_msg.get("Message-ID", "") or f"pst_{folder_label}_{i}")
                num_att = int(pm.get_number_of_attachments() or 0)
                for a_idx in range(num_att):
                    try:
                        att = pm.get_attachment(a_idx)
                        raw_bytes = _read_pypff_attachment_bytes(att)
                        att_name = _extract_pypff_attachment_name(att, a_idx)
                        att_mime = mimetypes.guess_type(att_name)[0] or "application/octet-stream"
                        meta, is_susp = _save_attachment_bytes(raw_bytes, att_name, att_mime, attach_dir, msg_id, a_idx + 1)
                        extra_attachments.append(meta)
                        if is_susp:
                            extra_susp = True
                    except Exception as att_exc:
                        _warn(f"Adjunto corrupto #{a_idx + 1} en '{folder_label}' ({pst_path.name}): {att_exc}")
                        continue

                results.append(
                    _build_email_artifact(
                        eml_msg,
                        source_path=f"{pst_path}::{folder_label}/msg_{i}",
                        client_name="Outlook PST/OST",
                        folder_name=folder_label,
                        attach_dir=attach_dir,
                        extra_attachments=extra_attachments,
                        extra_suspicious_attach=extra_susp,
                        override_ts_utc=_parse_date_utc(msg_dt),
                        detected_format="pst_ost",
                        extra_html_body=html_body,
                    )
                )
                folder_parsed += 1
                if folder_parsed % 100 == 0:
                    _notify(f"Procesando carpeta {folder_label}: {folder_parsed}/{num_msgs} correos...")
            except Exception as msg_exc:
                _warn(f"Mensaje corrupto #{i} en carpeta '{folder_label}' ({pst_path.name}): {msg_exc}")
                continue

        if folder_parsed > 0:
            _notify(f"Procesando carpeta {folder_label}: {folder_parsed} correos...")

        try:
            num_sub = int(folder.get_number_of_sub_folders() or 0)
        except Exception as sub_cnt_exc:
            _warn(f"No se pudo listar subcarpetas en '{folder_label}' ({pst_path.name}): {sub_cnt_exc}")
            num_sub = 0

        for j in range(num_sub):
            if len(results) >= max_messages:
                break
            try:
                sub = folder.get_sub_folder(j)
                sub_name = _decode_pypff_text(sub.get_name()).strip() or f"Folder_{j}"
                next_path = f"{folder_path}/{sub_name}" if folder_path else sub_name
                _walk_folder(sub, next_path)
            except Exception as sub_exc:
                _warn(f"Carpeta corrupta #{j} dentro de '{folder_label}' ({pst_path.name}): {sub_exc}")
                continue

    try:
        _notify(f"Abriendo contenedor Outlook {pst_path.name} con pypff...")
        root = pst_file.get_root_folder()
        if root:
            _walk_folder(root, "")
    finally:
        pst_file.close()

    return results


def _parse_pffexport_dir(export_root: Path, pst_path: Path, attach_dir: Path, max_messages: int) -> list[dict[str, Any]]:
    """Reconstruye correos desde la estructura de salida real de pffexport (MessageXXXXX/)."""
    results: list[dict[str, Any]] = []
    if not export_root.is_dir():
        return results

    for msg_dir in sorted(export_root.rglob("*")):
        if len(results) >= max_messages:
            break
        if not msg_dir.is_dir():
            continue
        has_msg = (
            (msg_dir / "InternetHeaders.txt").is_file()
            or (msg_dir / "OutlookHeaders.txt").is_file()
            or (msg_dir / "Message.txt").is_file()
            or (msg_dir / "Message.html").is_file()
        )
        if not has_msg:
            continue

        eml_msg = EmailMessage()
        inet_hdr = msg_dir / "InternetHeaders.txt"
        if inet_hdr.is_file():
            _apply_raw_transport_headers(eml_msg, inet_hdr.read_text(encoding="utf-8", errors="replace"))

        outlook_hdr = msg_dir / "OutlookHeaders.txt"
        if outlook_hdr.is_file():
            for line in outlook_hdr.read_text(encoding="utf-8", errors="replace").splitlines():
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                k_low, v = k.strip().lower(), v.strip()
                if not v:
                    continue
                if k_low in ("sender", "from") and "From" not in eml_msg:
                    eml_msg["From"] = v
                elif k_low == "subject" and "Subject" not in eml_msg:
                    eml_msg["Subject"] = v
                elif k_low in ("sent", "client submit time", "delivery time") and "Date" not in eml_msg:
                    eml_msg["Date"] = v
                elif k_low in ("to", "recipients") and "To" not in eml_msg:
                    eml_msg["To"] = v

        body = ""
        if (msg_dir / "Message.txt").is_file():
            body = (msg_dir / "Message.txt").read_text(encoding="utf-8", errors="replace")
        elif (msg_dir / "Message.html").is_file():
            body = _strip_html((msg_dir / "Message.html").read_text(encoding="utf-8", errors="replace"))
        eml_msg.set_content(body)

        extra_attachments: list[dict[str, Any]] = []
        extra_susp = False
        att_folder = msg_dir / "Attachments"
        if att_folder.is_dir():
            msg_id = str(eml_msg.get("Message-ID", "") or msg_dir.name)
            for idx, af in enumerate(sorted(att_folder.iterdir()), start=1):
                if af.is_file():
                    raw_b = af.read_bytes()
                    ctype = mimetypes.guess_type(af.name)[0] or "application/octet-stream"
                    meta, is_susp = _save_attachment_bytes(raw_b, af.name, ctype, attach_dir, msg_id, idx)
                    extra_attachments.append(meta)
                    if is_susp:
                        extra_susp = True

        folder_name = msg_dir.parent.name
        is_orphan = "orphans" in str(export_root).lower()
        results.append(
            _build_email_artifact(
                eml_msg,
                source_path=f"{pst_path}::{msg_dir.relative_to(export_root)}",
                client_name="Outlook PST/OST",
                folder_name=folder_name,
                attach_dir=attach_dir,
                extra_deleted=is_orphan,
                extra_attachments=extra_attachments,
                extra_suspicious_attach=extra_susp,
                detected_format="pst_ost",
            )
        )
    return results


def parse_pst_ost_file(
    pst_path: Path,
    attach_dir: Path,
    warnings: list[str],
    max_messages: int = 5000,
    progress_cb: Callable[[str], None] | None = None,
) -> list[dict[str, Any]]:
    """Extrae correos de PST/OST probando en orden: pypff -> readpst -> pffexport."""
    # Nivel 1: pypff (nativo)
    try:
        import pypff  # noqa: F401
        return _parse_pst_with_pypff(
            pst_path,
            attach_dir,
            max_messages,
            warnings=warnings,
            progress_cb=progress_cb,
        )
    except ImportError:
        pass
    except Exception as exc:
        msg = f"pypff falló en {pst_path.name} ({exc}); probando herramientas CLI."
        warnings.append(msg)
        if progress_cb:
            progress_cb(f"[AVISO] {msg}")

    # Nivel 2: readpst (prioritario sobre pffexport porque genera .eml completos)
    readpst_bin = shutil.which("readpst")
    if readpst_bin:
        out_dir = attach_dir.parent / f"_pst_readpst_{hashlib.md5(str(pst_path).encode()).hexdigest()[:8]}"
        out_dir.mkdir(parents=True, exist_ok=True)
        try:
            from backend.modules.common import hidden_subprocess_kwargs
            proc = subprocess.run(
                [readpst_bin, "-e", "-D", "-o", str(out_dir), str(pst_path)],
                capture_output=True,
                text=True,
                timeout=600,
                **hidden_subprocess_kwargs(),
            )
            results: list[dict[str, Any]] = []
            for sub_eml in sorted(out_dir.rglob("*.eml")):
                if len(results) >= max_messages:
                    break
                try:
                    msg = email.message_from_bytes(sub_eml.read_bytes(), policy=policy.default)
                    results.append(
                        _build_email_artifact(
                            msg,
                            source_path=f"{pst_path}::{sub_eml.relative_to(out_dir)}",
                            client_name="Outlook PST/OST",
                            folder_name=sub_eml.parent.name,
                            attach_dir=attach_dir,
                            detected_format="pst_ost",
                        )
                    )
                except Exception:
                    continue
            if results or proc.returncode == 0:
                return results
        except Exception as exc:
            warnings.append(f"readpst falló en {pst_path.name}: {exc}")

    # Nivel 3: pffexport (corregido: lee <prefix>.export y <prefix>.orphans)
    pffexport_bin = shutil.which("pffexport")
    if pffexport_bin:
        prefix = attach_dir.parent / f"_pst_pff_{hashlib.md5(str(pst_path).encode()).hexdigest()[:8]}"
        try:
            from backend.modules.common import hidden_subprocess_kwargs
            subprocess.run(
                [pffexport_bin, "-m", "all", "-t", str(prefix), str(pst_path)],
                capture_output=True,
                text=True,
                timeout=600,
                **hidden_subprocess_kwargs(),
            )
            results = []
            for suffix in (".export", ".orphans"):
                exp_dir = Path(f"{prefix}{suffix}")
                if exp_dir.is_dir():
                    results.extend(_parse_pffexport_dir(exp_dir, pst_path, attach_dir, max_messages - len(results)))
            return results
        except Exception as exc:
            warnings.append(f"pffexport falló en {pst_path.name}: {exc}")

    warnings.append(
        f"No se pudo parsear {pst_path.name} (PST/OST): instala 'libpff-python' (pip) o 'readpst'/'pffexport' en el sistema."
    )
    return []


def parse_olm_file(olm_path: Path, attach_dir: Path, max_messages: int = 5000) -> list[dict[str, Any]]:
    """Parser nativo para archivos .olm (Outlook para Mac)."""
    results: list[dict[str, Any]] = []
    try:
        with zipfile.ZipFile(olm_path, "r") as zf:
            msg_entries = [n for n in zf.namelist() if n.lower().endswith(".xml") and "message_" in Path(n).name.lower()]
            for entry in msg_entries[:max_messages]:
                try:
                    root = ET.fromstring(zf.read(entry))
                    eml_msg = EmailMessage()

                    def _addrs(tag: str) -> str:
                        found: list[str] = []
                        for el in root.findall(f".//{tag}/emailAddress"):
                            addr = el.attrib.get("OPFContactEmailAddressAddress", "")
                            name = el.attrib.get("OPFContactEmailAddressName", "")
                            if addr:
                                found.append(f"{name} <{addr}>" if name else addr)
                        return ", ".join(found)

                    eml_msg["From"] = _addrs("OPFMessageCopyFromAddresses") or _addrs("OPFMessageCopySenderAddress")
                    eml_msg["To"] = _addrs("OPFMessageCopyToAddresses")
                    eml_msg["CC"] = _addrs("OPFMessageCopyCCAddresses")
                    eml_msg["Subject"] = (root.findtext(".//OPFMessageCopySubject") or "(Sin asunto)").strip()
                    eml_msg["Message-ID"] = (root.findtext(".//OPFMessageCopyMessageID") or "").strip()
                    sent_time = (root.findtext(".//OPFMessageCopySentTime") or root.findtext(".//OPFMessageCopyReceivedTime") or "").strip()
                    if sent_time:
                        eml_msg["Date"] = sent_time

                    body = root.findtext(".//OPFMessageCopyBody") or ""
                    if not body:
                        body = _strip_html(root.findtext(".//OPFMessageCopyHTMLBody") or "")
                    eml_msg.set_content(body)

                    # Adjuntos referenciados dentro del ZIP .olm
                    extra_attachments: list[dict[str, Any]] = []
                    extra_susp = False
                    msg_id = str(eml_msg.get("Message-ID", "") or entry)
                    for idx, att_el in enumerate(root.findall(".//OPFMessageCopyAttachmentList/messageAttachment"), start=1):
                        att_url = att_el.attrib.get("OPFAttachmentURL", "")
                        att_name = att_el.attrib.get("OPFAttachmentName", f"adjunto_{idx}.bin")
                        att_mime = att_el.attrib.get("OPFAttachmentContentType", "application/octet-stream")
                        if att_url and att_url in zf.namelist():
                            raw_b = zf.read(att_url)
                            meta, is_susp = _save_attachment_bytes(raw_b, att_name, att_mime, attach_dir, msg_id, idx)
                            extra_attachments.append(meta)
                            if is_susp:
                                extra_susp = True

                    folder_name = Path(entry).parent.name or "OLM"
                    results.append(
                        _build_email_artifact(
                            eml_msg,
                            source_path=f"{olm_path}::{entry}",
                            client_name="Outlook Mac (OLM)",
                            folder_name=folder_name,
                            attach_dir=attach_dir,
                            extra_attachments=extra_attachments,
                            extra_suspicious_attach=extra_susp,
                            override_ts_utc=_parse_date_utc(sent_time),
                            detected_format="outlook_olm",
                        )
                    )
                except Exception:
                    continue
    except Exception:
        pass
    return results


def parse_maildir_file(md_path: Path, attach_dir: Path) -> dict[str, Any] | None:
    """Parsea correos Maildir interpretando los flags de estado tras ':2,' (ej. T = Trashed)."""
    msg = email.message_from_bytes(md_path.read_bytes(), policy=policy.default)
    is_deleted = False
    if ":2," in md_path.name:
        flags = md_path.name.split(":2,", 1)[1]
        is_deleted = "T" in flags
    folder_name = md_path.parent.parent.name if md_path.parent.name.lower() in ("cur", "new", "tmp") else md_path.parent.name
    return _build_email_artifact(
        msg,
        source_path=str(md_path),
        client_name="Maildir",
        folder_name=folder_name or "Inbox",
        attach_dir=attach_dir,
        extra_deleted=is_deleted,
        detected_format="maildir",
    )


# ---------------------------------------------------------------------------
# Escáner principal (compatible con la interfaz previa)
# ---------------------------------------------------------------------------

def scan_emails_with_stats(
    evidence_path: Path,
    attach_dir: Path,
    max_per_mbox: int = 2000,
    progress_cb: Callable[[str], None] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    stats: dict[str, Any] = {
        "mbox": 0,
        "emlx": 0,
        "eml": 0,
        "maildir": 0,
        "msg": 0,
        "pst": 0,
        "olm": 0,
        "per_user": {},
        "warnings": [],
        "unparsed_containers": [],
    }

    if evidence_path.is_dir():
        for uroot in (evidence_path / "Users", evidence_path / "home"):
            if uroot.is_dir():
                for udir in uroot.iterdir():
                    if udir.is_dir() and not udir.name.startswith(".") and udir.name.lower() not in ("shared", "deleted users"):
                        stats["per_user"].setdefault(udir.name, {})
        if (evidence_path / "private" / "var" / "root").is_dir() or (evidence_path / "root").is_dir():
            stats["per_user"].setdefault("root", {})

    targets = [evidence_path] if evidence_path.is_file() else list(evidence_path.rglob("*"))
    rows: list[dict[str, Any]] = []
    seen_fp: dict[str, dict[str, Any]] = {}

    def _add(art: dict[str, Any] | None) -> None:
        if not art:
            return
        fp = art["raw"].get("email_fingerprint", "")
        if fp and fp in seen_fp:
            dups = seen_fp[fp]["raw"].setdefault("duplicate_paths", [])
            if art["path"] not in dups:
                dups.append(art["path"])
            return
        if fp:
            seen_fp[fp] = art
        uname = _extract_user_from_path(art.get("path") or "")
        cname = art["raw"].get("client") or "EML"
        u_entry = stats["per_user"].setdefault(uname, {})
        u_entry[cname] = u_entry.get(cname, 0) + 1
        rows.append(art)

    for f in targets:
        if not f.is_file():
            continue

        fmt = detect_email_format(f)
        if not fmt:
            continue

        p_low = str(f).replace("\\", "/").lower()

        if fmt == "pst_ost":
            stats["pst"] += 1
            for art in parse_pst_ost_file(
                f,
                attach_dir,
                stats["warnings"],
                max_messages=max_per_mbox,
                progress_cb=progress_cb,
            ):
                _add(art)

        elif fmt == "outlook_msg":
            stats["msg"] += 1
            try:
                _add(parse_msg_file(f, attach_dir, stats["warnings"]))
            except Exception as exc:
                stats["warnings"].append(f"Error parseando MSG {f.name}: {exc}")

        elif fmt == "outlook_olm":
            stats["olm"] += 1
            for art in parse_olm_file(f, attach_dir, max_messages=max_per_mbox):
                _add(art)

        elif fmt == "apple_emlx":
            stats["emlx"] += 1
            try:
                _add(parse_emlx_file(f, attach_dir))
            except Exception as exc:
                stats["warnings"].append(f"Error parseando EMLX {f.name}: {exc}")

        elif fmt == "maildir":
            stats["maildir"] += 1
            try:
                _add(parse_maildir_file(f, attach_dir))
            except Exception as exc:
                stats["warnings"].append(f"Error parseando Maildir {f.name}: {exc}")

        elif fmt == "eml":
            stats["eml"] += 1
            try:
                msg = email.message_from_bytes(f.read_bytes(), policy=policy.default)
                _add(_build_email_artifact(msg, str(f), "EML", f.parent.name, attach_dir, detected_format="eml"))
            except Exception as exc:
                stats["warnings"].append(f"Error parseando EML {f.name}: {exc}")

        elif fmt == "mbox":
            stats["mbox"] += 1
            if "thunderbird" in p_low:
                client = "Thunderbird"
            elif "seamonkey" in p_low:
                client = "SeaMonkey"
            elif ".mbox" in p_low and "/mail/" in p_low:
                client = "Apple Mail (MBOX)"
            else:
                client = "MBOX"
            try:
                mbox = mailbox.mbox(str(f))
                for idx, m in enumerate(mbox):
                    if idx >= max_per_mbox:
                        break
                    try:
                        msg = email.message_from_bytes(bytes(m), policy=policy.default)
                        _add(_build_email_artifact(msg, str(f), client, f.name, attach_dir, detected_format="mbox"))
                    except Exception:
                        continue
            except Exception as exc:
                stats["warnings"].append(f"Error parseando MBOX {f.name}: {exc}")

        elif fmt in ("outlook_express_dbx", "lotus_notes_nsf", "tnef_winmail"):
            stats["unparsed_containers"].append({"format": fmt, "path": _logical_evidence_path(str(f))})
            stats["warnings"].append(f"Contenedor detectado ({fmt}) que requiere extractor dedicado: {f.name}")

    return rows, stats


def scan_and_parse_emails(evidence_path: Path, attach_dir: Path, max_per_mbox: int = 2000) -> list[dict[str, Any]]:
    rows, _stats = scan_emails_with_stats(evidence_path, attach_dir, max_per_mbox=max_per_mbox)
    return rows