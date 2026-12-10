"""Pruebas reales para Anexo 9 TSA, Buscador Global FTS5, BitLocker FVE y VSS."""

from io import BytesIO
from pathlib import Path
from unittest.mock import patch

from docx import Document
from fastapi.testclient import TestClient

from backend.api import analysis as analysis_api
from backend.api import cases as cases_api
from backend.api import filesystem as fs_api
from backend.api import reports as reports_api
from backend.core.case_manager import CaseManager
from backend.core.database import get_case_db
from backend.core.forensic_image import (
    _BITLOCKER_KEY_CACHE,
    _is_bitlocker_stream,
    inspect_image_partitions,
)
from backend.main import app
from backend.modules.common import insert_artifacts_batch


def test_annex9_includes_tsa_seals_in_pdf_and_docx(tmp_path: Path, monkeypatch) -> None:
    cm = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "global.db")
    monkeypatch.setattr(cases_api, "case_manager", cm)
    monkeypatch.setattr(reports_api, "case_manager", cm)

    case = cm.create_case("TSA Annex9", "Verify Annex 9 TSA", "Perito")
    granted_tsr = bytes.fromhex("300b3003020100300406022a03")

    class FakeResp:
        def __init__(self, data: bytes) -> None:
            self._data = data

        def read(self) -> bytes:
            return self._data

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

    client = TestClient(app)
    with patch("backend.core.tsa.urllib.request.urlopen", return_value=FakeResp(granted_tsr)):
        seal_resp = client.post(
            f"/api/cases/{case['case_id']}/timestamps/seal",
            json={"target_type": "audit_chain", "tsa_url": "https://freetsa.org/tsr", "actor": "Perito"},
        )
    assert seal_resp.status_code == 200
    tsr_name = Path(seal_resp.json()["tsr_path"]).name

    r_docx = client.get(f"/api/cases/{case['case_id']}/reports/export/docx?include_audit_trail=true")
    assert r_docx.status_code == 200
    doc = Document(BytesIO(r_docx.content))
    full_text = "\n".join(p.text for p in doc.paragraphs)
    assert "Sellos de Tiempo Cualificados / RFC 3161 (1)" in full_text
    assert "https://freetsa.org/tsr" in full_text
    assert tsr_name in full_text

    r_pdf = client.get(f"/api/cases/{case['case_id']}/reports/export/pdf?include_audit_trail=true")
    assert r_pdf.status_code == 200
    assert r_pdf.content.startswith(b"%PDF-")


def test_global_search_grouped_and_tricky_queries_safe(tmp_path: Path, monkeypatch) -> None:
    cm = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "global.db")
    monkeypatch.setattr(cases_api, "case_manager", cm)
    monkeypatch.setattr(analysis_api, "case_manager", cm)

    case = cm.create_case("Global Search", "Test Ctrl+K", "Perito")
    case_db = Path(case["db_path"])
    ev_file = tmp_path / "sample_evidence.dd"
    ev_file.write_bytes(b"RAW")
    cm.register_evidence(case["case_id"], "sample_evidence.dd", str(ev_file), "raw", "Perito")

    insert_artifacts_batch(
        case_db,
        [
            {
                "artifact_type": "process",
                "source_module": "pecmd",
                "timestamp_utc": "2026-07-01T10:00:00Z",
                "path": r"C:\Users\Admin\file.exe",
                "name": "file.exe",
                "summary": r"Ejecutado C:\Users\Admin\file.exe hacia 192.168.1.10:443",
            },
            {
                "artifact_type": "email_message",
                "source_module": "email_parser",
                "timestamp_utc": "2026-07-01T10:05:00Z",
                "path": "/Inbox/msg1.eml",
                "name": "Factura urgente",
                "user": "user@dominio.es",
                "summary": "Correo enviado por user@dominio.es",
            },
        ],
    )
    with get_case_db(case_db) as conn:
        conn.execute(
            """
            INSERT INTO bookmarks (target_type, target_id, title, notes, tags, examiner, created_at_utc)
            VALUES ('artifact', '1', 'Hallazgo Admin', 'Revisar ruta C:\\Users\\Admin\\file.exe', 'critico', 'Perito', '2026-07-01T10:10:00Z')
            """
        )

    client = TestClient(app)
    for q_str in (r"C:\Users\Admin\file.exe", "user@dominio.es", "192.168.1.10:443", "sample_evidence"):
        resp = client.get(f"/api/cases/{case['case_id']}/search/global", params={"q": q_str, "limit": 10})
        assert resp.status_code == 200
        data = resp.json()
        assert data["total_count"] >= 1

    r_path = client.get(f"/api/cases/{case['case_id']}/search/global", params={"q": r"C:\Users\Admin\file.exe"}).json()
    assert len(r_path["groups"]["artifacts"]) >= 1
    assert len(r_path["groups"]["timeline"]) >= 1
    assert len(r_path["groups"]["bookmarks"]) >= 1

    r_mail = client.get(f"/api/cases/{case['case_id']}/search/global", params={"q": "user@dominio.es"}).json()
    assert len(r_mail["groups"]["emails"]) >= 1

    r_ev = client.get(f"/api/cases/{case['case_id']}/search/global", params={"q": "sample_evidence"}).json()
    assert len(r_ev["groups"]["evidences"]) == 1


def test_bitlocker_detection_ram_only_unlock_and_vss_endpoints(tmp_path: Path, monkeypatch) -> None:
    _BITLOCKER_KEY_CACHE.clear()
    cm = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "global.db")
    monkeypatch.setattr(cases_api, "case_manager", cm)
    monkeypatch.setattr(fs_api, "case_manager", cm)

    case = cm.create_case("BitLocker + VSS", "Test FVE & VSS", "Perito")
    case_db = Path(case["db_path"])

    # Imagen sintética con firma BitLocker "-FVE-FS-" en offset 3 (boot sector BDE)
    bde_img = tmp_path / "bitlocker_vol.dd"
    buf = bytearray(8192)
    buf[0:11] = b"\xeb\x58\x90-FVE-FS-"
    bde_img.write_bytes(bytes(buf))
    assert _is_bitlocker_stream(BytesIO(bytes(buf))) is True

    ev = cm.register_evidence(case["case_id"], "bitlocker_vol.dd", str(bde_img), "raw", "Perito")
    parts = inspect_image_partitions(bde_img)
    assert len(parts) == 1
    assert parts[0]["encrypted"] is True
    assert parts[0]["encryption_type"] == "bitlocker"
    assert parts[0]["unlocked"] is False

    client = TestClient(app)
    r_parts = client.get(f"/api/cases/{case['case_id']}/filesystem/partitions?evidence_id={ev['evidence_id']}")
    assert r_parts.status_code == 200
    assert r_parts.json()["partitions"][0]["encrypted"] is True

    # Desbloqueo en memoria sin guardar la clave en SQLite ni audit_log
    secret_key = "111111-222222-333333-444444-555555-666666-777777-888888"
    with patch("backend.api.filesystem.verify_bitlocker_unlock", return_value=True):
        r_unlock = client.post(
            f"/api/cases/{case['case_id']}/filesystem/unlock",
            json={
                "evidence_id": ev["evidence_id"],
                "partition_index": 0,
                "recovery_key": secret_key,
                "actor": "Perito",
            },
        )
    assert r_unlock.status_code == 200
    assert r_unlock.json()["unlocked"] is True

    with get_case_db(case_db) as conn:
        audit_rows = [dict(r) for r in conn.execute("SELECT * FROM audit_log WHERE action = 'bitlocker_unlock'").fetchall()]
        assert len(audit_rows) == 1
        assert secret_key not in str(audit_rows[0])

    # VSS sin instantáneas devuelve lista vacía limpia
    r_vss = client.get(f"/api/cases/{case['case_id']}/filesystem/vss?evidence_id={ev['evidence_id']}&partition_index=0")
    assert r_vss.status_code == 200
    assert r_vss.json()["snapshots"] == []

    # Verificar que vss_index se propaga a ForensicImageSession en /tree, /hex y /download
    captured_vss: list[int | None] = []

    class FakeVssEntry:
        name = "shadow_deleted.txt"
        path = "/shadow_deleted.txt"
        is_dir = False
        size = 11
        modified_utc = "2026-07-01T09:00:00+00:00"
        accessed_utc = ""
        created_utc = ""

    class FakeVssSession:
        def __init__(self, _path, partition_index=None, vss_index=None, recovery_keys=None):  # noqa: ANN001
            captured_vss.append(vss_index)
            self.engine_name = "dissect"

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def list_dir(self, _rel: str):
            return [FakeVssEntry()]

        def read_file_bytes(self, _rel: str, offset: int = 0, length: int | None = None):
            data = b"VSS_CONTENT"
            return (data[offset:] if length is None else data[offset : offset + length]), len(data), "2026-07-01T09:00:00+00:00"

        def read_file_sha256(self, _rel: str, _chunk: bytes, _total: int):
            return ("c" * 64), "file"

    with patch("backend.api.filesystem.ForensicImageSession", FakeVssSession):
        rt = client.get(f"/api/cases/{case['case_id']}/filesystem/tree?evidence_id={ev['evidence_id']}&path=/&vss_index=2")
        assert rt.status_code == 200
        assert rt.json()["source_mode"] == "dissect_vss"

        rh = client.get(f"/api/cases/{case['case_id']}/filesystem/hex?evidence_id={ev['evidence_id']}&path=/shadow_deleted.txt&vss_index=2")
        assert rh.status_code == 200
        assert "VSS_CONTENT" in rh.json()["strings"]

        rd = client.get(f"/api/cases/{case['case_id']}/filesystem/download?evidence_id={ev['evidence_id']}&path=/shadow_deleted.txt&vss_index=2")
        assert rd.status_code == 200
        assert rd.content == b"VSS_CONTENT"

    assert captured_vss == [2, 2, 2]
    _BITLOCKER_KEY_CACHE.clear()
