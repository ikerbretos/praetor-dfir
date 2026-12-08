"""Motor Universal de Forense de Correo Electrónico (Outlook PST/OST/MSG, Thunderbird MBOX, Apple Mail EMLX, EML)."""

from datetime import datetime, timezone
import email
from email import policy
from email.message import Message
from email.utils import getaddresses, parsedate_to_datetime
import hashlib
import html
import mailbox
import mimetypes
from pathlib import Path
import plistlib
import re
import shutil
from typing import Any

SUSPICIOUS_EXTS = {".exe", ".js", ".vbs", ".ps1", ".bat", ".scr", ".hta", ".cmd", ".com", ".pif", ".zip", ".rar", ".7z", ".iso"}
MBOX_NAMES = {"inbox", "sent", "drafts", "trash", "archives", "junk", "templates", "deleted", "sent items", "deleted items"}
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")


def _logical_evidence_path(full_path: str) -> str:
    norm = (full_path or "").replace("\\", "/")
    m = re.search(r"/extracted/[^/]+(/.*)$", norm, re.IGNORECASE)
    if m:
        return m.group(1)
    return norm


def _extract_user_from_path(full_path: str) -> str:
    norm = (full_path or "").replace("\\", "/")
    m = re.search(r"/(?:Users|home)/([^/]+)/", norm, re.IGNORECASE)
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
            if i > 0 and not parts[i - 1].lower().startswith("v"):
                account_name = parts[i - 1]
            break
    return account_name, folder_name


def _strip_html(raw_html: str) -> str:
    txt = re.sub(r"<(head|script|style)[^>]*>.*?</\1>", " ", raw_html, flags=re.DOTALL | re.IGNORECASE)
    txt = re.sub(r"<[^>]+>", " ", txt)
    return re.sub(r"\s+", " ", html.unescape(txt)).strip()


def _parse_date_utc(raw_date: str | None) -> str | None:
    if not raw_date:
        return None
    try:
        dt = parsedate_to_datetime(str(raw_date).strip())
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


def _analyze_headers(msg: Message) -> dict[str, Any]:
    received_list = msg.get_all("Received", []) or []
    ips: list[str] = []
    for rec in received_list:
        for ip in IP_RE.findall(str(rec)):
            if not ip.startswith(("127.", "0.")):
                ips.append(ip)
    x_orig = str(msg.get("X-Originating-IP", "") or "")
    for ip in IP_RE.findall(x_orig):
        if ip not in ips:
            ips.insert(0, ip)
    origin_ip = ips[-1] if ips else (ips[0] if ips else "N/D")

    auth_res = " ".join(str(x) for x in (msg.get_all("Authentication-Results", []) or []))
    rec_spf = str(msg.get("Received-SPF", "") or "")
    dkim_sig = str(msg.get("DKIM-Signature", "") or "")

    spf_status = "none"
    if "fail" in rec_spf.lower() or "spf=fail" in auth_res.lower() or "spf=softfail" in auth_res.lower():
        spf_status = "fail"
    elif "pass" in rec_spf.lower() or "spf=pass" in auth_res.lower():
        spf_status = "pass"

    dkim_status = "none"
    if "dkim=fail" in auth_res.lower():
        dkim_status = "fail"
    elif "dkim=pass" in auth_res.lower() or dkim_sig:
        dkim_status = "pass"

    dmarc_status = "none"
    if "dmarc=fail" in auth_res.lower():
        dmarc_status = "fail"
    elif "dmarc=pass" in auth_res.lower():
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
    if spf_status == "fail" or dkim_status == "fail" or dmarc_status == "fail":
        spoofing_alert = True
        spoof_severity = "high"
        spoof_reason = f"Autenticación fallida (SPF={spf_status}, DKIM={dkim_status}, DMARC={dmarc_status})"
    elif from_dom and ((ret_dom and ret_dom != from_dom) or (rep_dom and rep_dom != from_dom)):
        spoofing_alert = True
        spoof_severity = "medium"
        spoof_reason = f"Discrepancia de dominio From ({from_dom}) vs Return-Path/Reply-To ({ret_dom or rep_dom})"

    raw_headers = {k: str(v) for k, v in msg.items()}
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


def _extract_body_and_attachments(
    msg: Message,
    attach_dir: Path,
    msg_id: str,
) -> tuple[str, list[dict[str, Any]], bool]:
    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict[str, Any]] = []
    suspicious_attach = False

    attach_dir.mkdir(parents=True, exist_ok=True)
    safe_mid = re.sub(r"[^a-zA-Z0-9._-]", "_", msg_id or "msg")[:40]

    for part in msg.walk():
        if part.is_multipart():
            continue
        disp = str(part.get_content_disposition() or "").lower()
        fname = part.get_filename()
        ctype = (part.get_content_type() or "").lower()

        if fname or disp == "attachment":
            raw_bytes = part.get_payload(decode=True) or b""
            orig_name = fname or f"adjunto_{len(attachments) + 1}{mimetypes.guess_extension(ctype) or '.bin'}"
            safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", orig_name)
            dest = attach_dir / f"{safe_mid}_{safe_name}"
            dest.write_bytes(raw_bytes)
            sha256 = hashlib.sha256(raw_bytes).hexdigest()
            md5 = hashlib.md5(raw_bytes).hexdigest()

            ext = Path(orig_name).suffix.lower()
            suffixes = [s.lower() for s in Path(orig_name).suffixes]
            is_susp = ext in SUSPICIOUS_EXTS or len(suffixes) >= 2 and suffixes[-1] in SUSPICIOUS_EXTS
            if is_susp:
                suspicious_attach = True

            attachments.append(
                {
                    "filename": orig_name,
                    "saved_path": str(dest),
                    "size_bytes": len(raw_bytes),
                    "sha256": sha256,
                    "md5": md5,
                    "mime_type": ctype,
                    "extension": ext,
                    "suspicious": is_susp,
                    "mime_mismatch": bool(ctype and mimetypes.guess_type(orig_name)[0] and ctype != mimetypes.guess_type(orig_name)[0] and not (ctype == "image/jpeg" and ext in (".jpg", ".jpeg"))),
                    "expected_mime": mimetypes.guess_type(orig_name)[0] or "",
                    "parent_message_id": msg_id,
                }
            )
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

    body = "\n".join(plain_parts).strip()
    if not body and html_parts:
        body = _strip_html("\n".join(html_parts))
    return body, attachments, suspicious_attach


def _build_email_artifact(
    msg: Message,
    source_path: str,
    client_name: str,
    folder_name: str,
    attach_dir: Path,
    extra_deleted: bool = False,
    apple_flags: dict[str, bool] | None = None,
    account_name: str = "",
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
    ts_utc = _parse_date_utc(raw_date)
    mailer = str(msg.get("User-Agent", "") or msg.get("X-Mailer", "") or "").strip()

    # Detección de eliminados (Thunderbird X-Mozilla-Status 0x0008, Apple Mail, carpeta Trash/Deleted)
    is_deleted = extra_deleted or any(k in folder_name.lower() for k in ("trash", "deleted", "eliminados", "papelera"))
    moz_status = str(msg.get("X-Mozilla-Status", "") or "").strip()
    if moz_status:
        try:
            if int(moz_status, 16) & 0x0008:
                is_deleted = True
        except ValueError:
            pass

    hdr_info = _analyze_headers(msg)
    body, attachments, susp_attach = _extract_body_and_attachments(msg, attach_dir, msg_id or subject)
    body_sha = hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()
    fp = hashlib.sha256(f"{msg_id}|{ts_utc or ''}|{from_val}|{subject}|{body_sha}".encode("utf-8", errors="replace")).hexdigest()

    state_lbl = "ELIMINADO" if is_deleted else ("SPOOFING" if hdr_info["spoofing_alert"] else "ACTIVO")
    severity = "high" if (is_deleted or susp_attach or hdr_info["spoof_severity"] == "high") else (
        "medium" if hdr_info["spoof_severity"] == "medium" else "info"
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
            "body_excerpt": body[:1500],
            "email_fingerprint": fp,
            "raw_headers": hdr_info["raw_headers"],
        },
    }


def parse_emlx_file(emlx_path: Path, attach_dir: Path) -> dict[str, Any] | None:
    raw = emlx_path.read_bytes()
    nl = raw.find(b"\n")
    if nl == -1:
        return None
    try:
        byte_len = int(raw[:nl].strip())
        msg_bytes = raw[nl + 1 : nl + 1 + byte_len]
        plist_bytes = raw[nl + 1 + byte_len :].strip()
    except Exception:
        return None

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
    )


def parse_msg_file(msg_path: Path, attach_dir: Path) -> dict[str, Any] | None:
    try:
        import extract_msg  # type: ignore
    except ImportError:
        return None
    m = extract_msg.openMsg(str(msg_path))
    try:
        eml_msg = email.message.EmailMessage()
        eml_msg["From"] = str(getattr(m, "sender", "") or "")
        eml_msg["To"] = str(getattr(m, "to", "") or "")
        eml_msg["CC"] = str(getattr(m, "cc", "") or "")
        eml_msg["Subject"] = str(getattr(m, "subject", "(Sin asunto)") or "(Sin asunto)")
        eml_msg["Date"] = str(getattr(m, "date", "") or "")
        eml_msg["Message-ID"] = str(getattr(m, "messageId", "") or "")
        body_txt = str(getattr(m, "body", "") or "") or _strip_html(str(getattr(m, "htmlBody", "") or ""))
        eml_msg.set_content(body_txt)
        return _build_email_artifact(
            eml_msg,
            source_path=str(msg_path),
            client_name="Outlook MSG",
            folder_name=msg_path.parent.name,
            attach_dir=attach_dir,
        )
    finally:
        m.close()


def _is_mbox_file(path: Path) -> bool:
    ext = path.suffix.lower()
    if ext in (".msf", ".dat", ".json", ".sqlite", ".db", ".plist", ".log", ".txt"):
        return False
    p_low = str(path).replace("\\", "/").lower()
    if ext == ".mbox":
        return True
    if ext == "" and (path.name.lower() in MBOX_NAMES or any(d in p_low for d in ("thunderbird", "/mail/", "/imapmail/", "local folders"))):
        try:
            with path.open("rb") as f:
                head = f.read(5)
            return head == b"From "
        except Exception:
            return False
    return False


def scan_emails_with_stats(evidence_path: Path, attach_dir: Path, max_per_mbox: int = 2000) -> tuple[list[dict[str, Any]], dict[str, int]]:
    stats: dict[str, Any] = {"mbox": 0, "emlx": 0, "eml": 0, "msg": 0, "pst": 0, "per_user": {}}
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
        ext = f.suffix.lower()
        name_low = f.name.lower()
        p_low = str(f).replace("\\", "/").lower()

        if ext in (".pst", ".ost"):
            stats["pst"] += 1
            import shutil, subprocess
            pst_tool = shutil.which("pffexport") or shutil.which("readpst")
            if pst_tool:
                pst_out = attach_dir.parent / f"pst_{f.stem}"
                pst_out.mkdir(parents=True, exist_ok=True)
                try:
                    cmd = [pst_tool, "-t", str(pst_out), str(f)] if "pffexport" in pst_tool.lower() else [pst_tool, "-e", "-o", str(pst_out), str(f)]
                    subprocess.run(cmd, capture_output=True, timeout=300)
                    for sub_eml in pst_out.rglob("*.eml"):
                        try:
                            msg = email.message_from_bytes(sub_eml.read_bytes(), policy=policy.default)
                            _add(_build_email_artifact(msg, f"{f}::{sub_eml.name}", "Outlook", sub_eml.parent.name, attach_dir))
                        except Exception:
                            continue
                except Exception:
                    pass
        elif ext == ".eml":
            stats["eml"] += 1
            try:
                msg = email.message_from_bytes(f.read_bytes(), policy=policy.default)
                _add(_build_email_artifact(msg, str(f), "EML", f.parent.name, attach_dir))
            except Exception:
                continue
        elif name_low.endswith(".emlx"):
            stats["emlx"] += 1
            try:
                _add(parse_emlx_file(f, attach_dir))
            except Exception:
                continue
        elif ext == ".msg":
            stats["msg"] += 1
            try:
                _add(parse_msg_file(f, attach_dir))
            except Exception:
                continue
        elif _is_mbox_file(f):
            stats["mbox"] += 1
            client = "Thunderbird" if "thunderbird" in p_low else "MBOX"
            try:
                mbox = mailbox.mbox(str(f))
                for idx, m in enumerate(mbox):
                    if idx >= max_per_mbox:
                        break
                    try:
                        raw_bytes = bytes(m)
                        msg = email.message_from_bytes(raw_bytes, policy=policy.default)
                        _add(_build_email_artifact(msg, str(f), client, f.name, attach_dir))
                    except Exception:
                        continue
            except Exception:
                continue

    return rows, stats


def scan_and_parse_emails(evidence_path: Path, attach_dir: Path, max_per_mbox: int = 2000) -> list[dict[str, Any]]:
    rows, _stats = scan_emails_with_stats(evidence_path, attach_dir, max_per_mbox=max_per_mbox)
    return rows
