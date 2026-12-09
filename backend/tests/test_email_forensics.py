"""Pruebas del motor universal de forense de correo electrónico (Thunderbird MBOX, Apple Mail EMLX, Spoofing, Adjuntos)."""

from pathlib import Path
import plistlib
from typing import Any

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


def test_pst_ost_native_pypff_recursion_api_and_fault_tolerance(tmp_path: Path, monkeypatch) -> None:
    import datetime as dt
    import hashlib
    import sys
    import types
    from fastapi.testclient import TestClient
    from backend.main import app
    from backend.api import cases as cases_api
    from backend.api import emails as emails_api
    from backend.api import connections as conn_api
    from backend.core.connections_engine import build_graph
    from backend.modules.email_forensics import detect_email_format

    # 1. Detección por magic bytes !BDN (PST/OST) y OLE2 (__substg1.0_ MSG)
    pst_file = tmp_path / "mailbox.pst"
    pst_file.write_bytes(b"!BDN" + b"\x00" * 64)
    ost_file = tmp_path / "cached.ost"
    ost_file.write_bytes(b"!BDN" + b"\x00" * 64)
    msg_file = tmp_path / "single.msg"
    msg_file.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 32 + b"__substg1.0_" + b"\x00" * 32)

    assert detect_email_format(pst_file) == "pst_ost"
    assert detect_email_format(ost_file) == "pst_ost"
    assert detect_email_format(msg_file) == "outlook_msg"

    # 2. Inferencia automática en CaseManager.register_evidence
    cm = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "global.db")
    monkeypatch.setattr(cases_api, "case_manager", cm)
    monkeypatch.setattr(emails_api, "case_manager", cm)
    monkeypatch.setattr(conn_api, "case_manager", cm)

    case = cm.create_case("Outlook PST Case", "Investigacion PST/OST", "Perito")
    case_db = Path(case["db_path"])
    ev_pst = cm.register_evidence(case["case_id"], "mailbox.pst", str(pst_file), "raw", "Perito")
    ev_ost = cm.register_evidence(case["case_id"], "cached.ost", str(ost_file), "raw", "Perito")
    ev_msg = cm.register_evidence(case["case_id"], "single.msg", str(msg_file), "raw", "Perito")
    assert ev_pst["evidence_type"] == "outlook_pst"
    assert ev_ost["evidence_type"] == "outlook_ost"
    assert ev_msg["evidence_type"] == "outlook_msg"

    # 3. Mock de pypff.file() con carpetas anidadas, adjuntos, mensaje corrupto y carpeta corrupta
    class FakeAttachment:
        def __init__(self, filename: str, payload: bytes) -> None:
            self._filename = filename
            self._payload = payload
            self._pos = 0

        def get_long_filename(self) -> str:
            return self._filename

        def get_short_filename(self) -> str:
            return "ATT1.BIN"

        def get_size(self) -> int:
            return len(self._payload)

        def seek_offset(self, offset: int, whence: int = 0) -> None:
            if whence == 0:
                self._pos = offset

        def read_buffer(self, size: int) -> bytes:
            chunk = self._payload[self._pos : self._pos + size]
            self._pos += len(chunk)
            return chunk

    class FakeMessage:
        def __init__(
            self,
            subject: str,
            sender_name: str,
            headers: str,
            plain: str,
            html: str,
            delivery_dt: dt.datetime,
            attachments: list[FakeAttachment] | None = None,
            corrupt: bool = False,
        ) -> None:
            self._subject = subject
            self._sender = sender_name
            self._headers = headers
            self._plain = plain
            self._html = html
            self._dt = delivery_dt
            self._attachments = attachments or []
            self._corrupt = corrupt

        def get_transport_headers(self) -> str:
            if self._corrupt:
                raise RuntimeError("Corrupt MAPI transport headers stream")
            return self._headers

        def get_sender_name(self) -> str:
            return self._sender

        def get_subject(self) -> str:
            return self._subject

        def get_delivery_time(self) -> dt.datetime:
            return self._dt

        def get_client_submit_time(self) -> dt.datetime:
            return self._dt

        def get_creation_time(self) -> dt.datetime:
            return self._dt

        def get_plain_text_body(self) -> bytes:
            return self._plain.encode("utf-8")

        def get_html_body(self) -> bytes:
            return self._html.encode("utf-8")

        def get_number_of_attachments(self) -> int:
            return len(self._attachments)

        def get_attachment(self, idx: int) -> FakeAttachment:
            return self._attachments[idx]

    class FakeFolder:
        def __init__(self, name: str, messages: list[FakeMessage], sub_folders: list[Any] | None = None) -> None:
            self._name = name
            self._messages = messages
            self._sub_folders = sub_folders or []

        def get_name(self) -> str:
            return self._name

        def get_number_of_sub_messages(self) -> int:
            return len(self._messages)

        def get_sub_message(self, idx: int) -> FakeMessage:
            return self._messages[idx]

        def get_number_of_sub_folders(self) -> int:
            return len(self._sub_folders)

        def get_sub_folder(self, idx: int) -> Any:
            item = self._sub_folders[idx]
            if isinstance(item, Exception):
                raise item
            return item

    att_bytes = b"%PDF-1.4 FAKE PAYLOAD"
    att_sha = hashlib.sha256(att_bytes).hexdigest()

    msg_inbox_ok = FakeMessage(
        subject="Urgente: Transferencia Bancaria",
        sender_name="CEO Spoof",
        headers=(
            "Message-ID: <pst-msg-1@evil.example>\n"
            "From: ceo-spoof@evil.example\n"
            "To: cfo@acme.local\n"
            "Cc: audit@acme.local\n"
            "In-Reply-To: <thread-root@acme.local>\n"
            "Received: from relay.evil.example ([203.0.113.55]) by mail.acme.local\n"
            "Authentication-Results: mail.acme.local; spf=fail; dkim=none\n"
        ),
        plain="Por favor revisa el documento adjunto.",
        html="<html><body><p>Hola <b>CFO</b></p><script>alert(1)</script></body></html>",
        delivery_dt=dt.datetime(2026, 3, 15, 14, 30, 0, tzinfo=dt.timezone.utc),
        attachments=[FakeAttachment("orden_pago.pdf", att_bytes)],
    )
    msg_inbox_corrupt = FakeMessage(
        subject="Corrupt",
        sender_name="Broken",
        headers="",
        plain="",
        html="",
        delivery_dt=dt.datetime(2026, 3, 15, 14, 31, 0, tzinfo=dt.timezone.utc),
        corrupt=True,
    )
    msg_deleted = FakeMessage(
        subject="Borrado Evidencia",
        sender_name="Insider",
        headers=(
            "Message-ID: <pst-msg-2@acme.local>\n"
            "From: insider@acme.local\n"
            "To: external@drop.example\n"
        ),
        plain="Te envio el backup.",
        html="",
        delivery_dt=dt.datetime(2026, 3, 16, 8, 0, 0, tzinfo=dt.timezone.utc),
    )

    root_folder = FakeFolder(
        "",
        [],
        [
            FakeFolder(
                "Top of Personal Folders",
                [],
                [
                    FakeFolder("Inbox", [msg_inbox_ok, msg_inbox_corrupt]),
                    FakeFolder("Deleted Items", [msg_deleted]),
                    RuntimeError("Corrupt B-Tree node in folder"),
                ],
            )
        ],
    )

    class FakePffFile:
        def open(self, path: str) -> None:
            self.path = path

        def get_root_folder(self) -> FakeFolder:
            return root_folder

        def close(self) -> None:
            return None

    fake_pypff = types.SimpleNamespace(file=FakePffFile)
    monkeypatch.setitem(sys.modules, "pypff", fake_pypff)

    progress_logs: list[str] = []
    res = EmailParserPlugin().run(
        case_db,
        pst_file,
        tmp_path / "out",
        actor="Perito",
        evidence_id=ev_pst["evidence_id"],
        progress_cb=progress_logs.append,
    )
    assert res.success is True
    assert res.records_ingested == 2
    assert any("Procesando carpeta Inbox: 1 correos..." in line for line in progress_logs)
    assert any("[AVISO] Mensaje corrupto #1" in line for line in progress_logs)
    assert any("[AVISO] Carpeta corrupta #2" in line for line in progress_logs)

    with get_case_db(case_db) as conn:
        tl_count = conn.execute("SELECT COUNT(*) FROM timeline_events").fetchone()[0]
    assert tl_count == 2

    client = TestClient(app)
    folders_resp = client.get(f"/api/cases/{case['case_id']}/emails/folders")
    assert folders_resp.status_code == 200
    f_data = folders_resp.json()
    assert f_data["counts"]["all"] == 2
    assert f_data["counts"]["deleted"] == 1
    assert f_data["counts"]["attachments"] == 1
    assert f_data["counts"]["spoofing"] == 1

    list_resp = client.get(f"/api/cases/{case['case_id']}/emails")
    assert list_resp.status_code == 200
    items = list_resp.json()["items"]
    assert len(items) == 2

    inbox_email = next(i for i in items if i["subject"] == "Urgente: Transferencia Bancaria")
    assert inbox_email["folder"] == "Inbox"
    assert inbox_email["date_utc"].startswith("2026-03-15T14:30:00")

    detail_resp = client.get(f"/api/cases/{case['case_id']}/emails/{inbox_email['id']}")
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert "<b>CFO</b>" in detail["body_html"]
    assert "<script>" not in detail["body_html"]
    assert len(detail["attachments"]) == 1
    assert detail["attachments"][0]["filename"] == "orden_pago.pdf"
    assert detail["attachments"][0]["sha256"] == att_sha

    att_dl = client.get(f"/api/cases/{case['case_id']}/emails/{inbox_email['id']}/attachments/0")
    assert att_dl.status_code == 200
    assert att_dl.content == att_bytes

    graph = build_graph(case_db, evidence_id=ev_pst["evidence_id"])
    node_labels = {n["id"]: n["label"] for n in graph["nodes"]}
    label_pairs = {(node_labels.get(e["source"]), node_labels.get(e["target"])) for e in graph["edges"]}
    assert ("ceo-spoof@evil.example", "cfo@acme.local") in label_pairs


def test_windows_installer_verifies_pypff_import() -> None:
    installer_script = Path(__file__).resolve().parents[2] / "installer" / "build_windows_installer.py"
    src = installer_script.read_text(encoding="utf-8")
    assert "pypff" in src
    assert "extract_msg" in src
