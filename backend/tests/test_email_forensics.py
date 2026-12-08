"""Pruebas del motor universal de forense de correo electrónico (Thunderbird MBOX, Apple Mail EMLX, Spoofing, Adjuntos)."""

from pathlib import Path
import plistlib

from backend.core.case_manager import CaseManager
from backend.core.database import get_case_db
from backend.core.report_analytics import build_dynamic_case_analytics
from backend.modules.browsers_mail_meta import EmailParserPlugin


def test_thunderbird_mbox_deleted_spoofing_and_attachments(tmp_path: Path) -> None:
    cm = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "global.db")
    case = cm.create_case("Email Forensics", "Thunderbird + EMLX", "Perito")
    case_db = Path(case["db_path"])

    ev = tmp_path / "extracted"
    tb_dir = ev / "Users" / "tracy" / "Library" / "Thunderbird" / "Profiles" / "abc.default" / "Mail" / "Local Folders"
    tb_dir.mkdir(parents=True)

    mbox_content = (
        "From - Mon Jul 16 12:00:00 2012\n"
        "Message-ID: <msg1@example.com>\n"
        "From: attacker@evil.com\n"
        "To: tracy@victim.com\n"
        "Subject: Invoice\n"
        "Date: Mon, 16 Jul 2012 12:00:00 +0000\n"
        "Received: from mail.evil.com ([185.10.20.30]) by mx.victim.com\n"
        "Authentication-Results: mx.victim.com; spf=fail; dkim=none\n"
        "X-Mozilla-Status: 0009\n"
        "MIME-Version: 1.0\n"
        "Content-Type: multipart/mixed; boundary=\"BOUNDARY\"\n"
        "\n"
        "--BOUNDARY\n"
        "Content-Type: text/plain; charset=utf-8\n"
        "\n"
        "Please open the attached invoice.\n"
        "--BOUNDARY\n"
        "Content-Type: application/octet-stream; name=\"invoice.pdf.exe\"\n"
        "Content-Disposition: attachment; filename=\"invoice.pdf.exe\"\n"
        "\n"
        "MZFAKEPAYLOAD\n"
        "--BOUNDARY--\n"
    )
    (tb_dir / "Inbox").write_text(mbox_content, encoding="utf-8")

    # Apple Mail .emlx con plist de flags (0x02 = deleted)
    emlx_dir = ev / "Users" / "tracy" / "Library" / "Mail" / "V2" / "INBOX.mbox" / "Messages"
    emlx_dir.mkdir(parents=True)
    rfc_msg = (
        b"Message-ID: <apple1@icloud.com>\n"
        b"From: boss@company.com\n"
        b"To: tracy@company.com\n"
        b"Subject: Confidential\n"
        b"Date: Tue, 17 Jul 2012 09:30:00 +0000\n"
        b"\n"
        b"Top secret body.\n"
    )
    plist_bytes = plistlib.dumps({"flags": 0x02})
    (emlx_dir / "1001.emlx").write_bytes(f"{len(rfc_msg)}\n".encode("ascii") + rfc_msg + plist_bytes)

    res = EmailParserPlugin().run(case_db, ev, tmp_path / "out", actor="Perito")
    assert res.success is True
    assert res.records_ingested == 2

    with get_case_db(case_db) as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM artifacts WHERE source_module='email_parser'").fetchall()]
    assert len(rows) == 2
    assert all(r["severity"] == "high" for r in rows)
    assert any("185.10.20.30" in r["summary"] and "ELIMINADO" in r["summary"] for r in rows)

    attach_files = list((case_db.parent / "artifacts" / "email_attachments").glob("*invoice.pdf.exe"))
    assert len(attach_files) == 1

    analytics = build_dynamic_case_analytics(case_db)
    cats = {c["category"]: c for c in analytics["active_categories"]}
    assert "Correo y Comunicaciones" in cats
    assert cats["Correo y Comunicaciones"]["count"] == 2
