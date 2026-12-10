"""Pruebas reales para FTS5 triggers, cadena SHA-256 en audit_log, informes curados y TSA RFC 3161."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from docx import Document
from fastapi.testclient import TestClient

from backend.api import analysis as analysis_api
from backend.api import cases as cases_api
from backend.api import reports as reports_api
from backend.core.audit import log_audit_event, verify_audit_chain
from backend.core.case_manager import CaseManager
from backend.core.database import ensure_case_schema_migrations, get_case_db
from backend.core.tsa import build_timestamp_request_der, parse_timestamp_response_der
from backend.main import app
from backend.modules.common import insert_artifacts_batch


def test_fts5_delete_update_triggers_and_rebuild_endpoint(tmp_path: Path, monkeypatch) -> None:
    cm = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "global.db")
    monkeypatch.setattr(cases_api, "case_manager", cm)
    monkeypatch.setattr(analysis_api, "case_manager", cm)

    case = cm.create_case("FTS5 Integrity", "Test triggers DELETE/UPDATE", "Perito")
    case_db = Path(case["db_path"])

    insert_artifacts_batch(
        case_db,
        [
            {
                "artifact_type": "process",
                "source_module": "pecmd",
                "timestamp_utc": "2026-05-01T10:00:00Z",
                "path": "/Windows/Prefetch/ALPHA_UNIQUE.pf",
                "name": "ALPHA_UNIQUE.pf",
                "summary": "Ejecutado ALPHA_UNIQUE.exe",
            },
            {
                "artifact_type": "process",
                "source_module": "pecmd",
                "timestamp_utc": "2026-05-01T10:05:00Z",
                "path": "/Windows/Prefetch/BETA_KEEP.pf",
                "name": "BETA_KEEP.pf",
                "summary": "Ejecutado BETA_KEEP.exe",
            },
        ],
    )

    with get_case_db(case_db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM artifacts_fts WHERE artifacts_fts MATCH 'ALPHA_UNIQUE'").fetchone()[0] == 1
        # Update trigger
        conn.execute("UPDATE artifacts SET summary = 'Renombrado GAMMA_UPDATED' WHERE name = 'ALPHA_UNIQUE.pf'")
        assert conn.execute("SELECT COUNT(*) FROM artifacts_fts WHERE artifacts_fts MATCH 'ALPHA_UNIQUE'").fetchone()[0] == 1  # name sigue teniendo ALPHA_UNIQUE
        assert conn.execute("SELECT COUNT(*) FROM artifacts_fts WHERE artifacts_fts MATCH 'GAMMA_UPDATED'").fetchone()[0] == 1
        # Delete trigger
        conn.execute("DELETE FROM artifacts WHERE name = 'ALPHA_UNIQUE.pf'")
        assert conn.execute("SELECT COUNT(*) FROM artifacts_fts WHERE artifacts_fts MATCH 'GAMMA_UPDATED'").fetchone()[0] == 0

        # Timeline update & delete trigger
        assert conn.execute("SELECT COUNT(*) FROM timeline_fts WHERE timeline_fts MATCH 'BETA_KEEP'").fetchone()[0] == 1
        conn.execute("UPDATE timeline_events SET description = 'DELTA_TIMELINE_MOD' WHERE description LIKE '%BETA_KEEP%'")
        assert conn.execute("SELECT COUNT(*) FROM timeline_fts WHERE timeline_fts MATCH 'BETA_KEEP'").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM timeline_fts WHERE timeline_fts MATCH 'DELTA_TIMELINE_MOD'").fetchone()[0] == 1
        conn.execute("DELETE FROM timeline_events WHERE description = 'DELTA_TIMELINE_MOD'")
        assert conn.execute("SELECT COUNT(*) FROM timeline_fts WHERE timeline_fts MATCH 'DELTA_TIMELINE_MOD'").fetchone()[0] == 0

        # Simular desincronización y probar rebuild automático en migración
        conn.execute("INSERT INTO artifacts_fts(artifacts_fts) VALUES('delete-all')")
        assert conn.execute("SELECT COUNT(*) FROM artifacts_fts WHERE artifacts_fts MATCH 'BETA_KEEP'").fetchone()[0] == 0
        ensure_case_schema_migrations(conn)
        assert conn.execute("SELECT COUNT(*) FROM artifacts_fts WHERE artifacts_fts MATCH 'BETA_KEEP'").fetchone()[0] == 1

    client = TestClient(app)
    resp = client.post(f"/api/cases/{case['case_id']}/search/rebuild-fts")
    assert resp.status_code == 200
    assert resp.json()["status"] == "rebuilt"
    assert resp.json()["artifacts_indexed"] == 1


def test_audit_log_cryptographic_chain_and_tamper_detection(tmp_path: Path, monkeypatch) -> None:
    cm = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "global.db")
    monkeypatch.setattr(cases_api, "case_manager", cm)

    case = cm.create_case("Audit Chain", "Test SHA-256 chain", "Perito")
    case_db = Path(case["db_path"])

    # Inserciones paralelas para comprobar ausencia de race conditions
    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [
            pool.submit(log_audit_event, case_db, "perito", f"parallel_action_{i}", "test_mod", details={"idx": i})
            for i in range(12)
        ]
        for f in futs:
            f.result()

    res = verify_audit_chain(case_db)
    assert res["valid"] is True
    assert res["total_entries"] >= 13
    assert res["verified_entries"] == res["total_entries"]
    assert res["broken_at_id"] is None
    assert len(res["last_hash"]) == 64

    client = TestClient(app)
    api_ok = client.get(f"/api/cases/{case['case_id']}/audit/verify")
    assert api_ok.status_code == 200
    assert api_ok.json()["valid"] is True

    # Manipulación maliciosa de una entrada intermedia
    with get_case_db(case_db) as conn:
        target_id = conn.execute("SELECT id FROM audit_log ORDER BY id ASC LIMIT 1 OFFSET 2").fetchone()["id"]
        conn.execute("UPDATE audit_log SET action = 'tampered_action' WHERE id = ?", (target_id,))

    broken = verify_audit_chain(case_db)
    assert broken["valid"] is False
    assert broken["broken_at_id"] == target_id

    api_bad = client.get(f"/api/cases/{case['case_id']}/audit/verify")
    assert api_bad.status_code == 200
    assert api_bad.json()["valid"] is False
    assert api_bad.json()["broken_at_id"] == target_id


def test_reports_bookmarks_only_and_audit_trail_pdf_docx(tmp_path: Path, monkeypatch) -> None:
    cm = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "global.db")
    monkeypatch.setattr(cases_api, "case_manager", cm)
    monkeypatch.setattr(reports_api, "case_manager", cm)

    case = cm.create_case("Curated Report", "Bookmarks & Audit Trail", "Perito")
    case_db = Path(case["db_path"])

    insert_artifacts_batch(
        case_db,
        [
            {
                "artifact_type": "process",
                "source_module": "pecmd",
                "timestamp_utc": "2026-06-01T12:00:00Z",
                "path": "/Windows/Prefetch/EVIL_PAYLOAD.pf",
                "name": "EVIL_PAYLOAD.pf",
                "summary": "Ejecutado binario sospechoso EVIL_PAYLOAD.exe",
                "raw": {"sha256": "a" * 64},
            },
            {
                "artifact_type": "document",
                "source_module": "tsk_evidence",
                "timestamp_utc": "2026-06-01T12:05:00Z",
                "path": "/Users/Alice/BENIGN_NOISE.txt",
                "name": "BENIGN_NOISE.txt",
                "summary": "Archivo benigno de relleno BENIGN_NOISE.txt",
            },
        ],
    )
    with get_case_db(case_db) as conn:
        evil_row = conn.execute("SELECT id FROM artifacts WHERE name = 'EVIL_PAYLOAD.pf'").fetchone()
        conn.execute(
            """
            INSERT INTO bookmarks (target_type, target_id, title, notes, tags, examiner, created_at_utc)
            VALUES ('artifact', ?, 'Binario malicioso EVIL_PAYLOAD', 'Confirmada persistencia en Prefetch', 'malware,clave', 'Perito', '2026-06-01T12:10:00Z')
            """,
            (str(evil_row["id"]),),
        )

    client = TestClient(app)
    r_docx = client.get(f"/api/cases/{case['case_id']}/reports/export/docx?bookmarks_only=true&include_audit_trail=true")
    assert r_docx.status_code == 200
    docx_out = tmp_path / "out.docx"
    docx_out.write_bytes(r_docx.content)

    doc = Document(str(docx_out))
    full_text = "\n".join(p.text for p in doc.paragraphs)
    assert "Hallazgos Marcados por el Perito (1)" in full_text
    assert "Confirmada persistencia en Prefetch" in full_text
    assert "Criterio de selección pericial" in full_text
    assert "Registro de Auditoría y Trazabilidad (UNE 71505 / 71506)" in full_text
    assert "VERIFICADA" in full_text
    assert "BENIGN_NOISE.txt" not in full_text

    r_pdf = client.get(f"/api/cases/{case['case_id']}/reports/export/pdf?bookmarks_only=true&include_audit_trail=true")
    assert r_pdf.status_code == 200
    assert r_pdf.content.startswith(b"%PDF-")


def test_tsa_rfc3161_opt_in_der_build_and_seal(tmp_path: Path, monkeypatch) -> None:
    cm = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "global.db")
    monkeypatch.setattr(cases_api, "case_manager", cm)
    monkeypatch.setattr(reports_api, "case_manager", cm)

    case = cm.create_case("TSA Case", "Test RFC 3161 opt-in", "Perito")
    sha_hex = "b" * 64
    tsq = build_timestamp_request_der(sha_hex, nonce=123456789)
    assert tsq[0] == 0x30
    assert bytes.fromhex(sha_hex) in tsq

    # Construir TimeStampResp válido (status=0 granted + token dummy SEQUENCE)
    granted_tsr = bytes.fromhex("300b3003020100300406022a03")
    parsed_ok = parse_timestamp_response_der(granted_tsr)
    assert parsed_ok["granted"] is True
    assert parsed_ok["status"] == "granted"

    rejected_tsr = bytes.fromhex("30053003020102")
    parsed_rej = parse_timestamp_response_der(rejected_tsr)
    assert parsed_rej["granted"] is False
    assert parsed_rej["status"] == "rejection"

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
    sealed = seal_resp.json()
    assert sealed["status"] == "granted"
    assert Path(sealed["tsr_path"]).is_file()

    list_resp = client.get(f"/api/cases/{case['case_id']}/timestamps")
    assert list_resp.status_code == 200
    items = list_resp.json()
    assert len(items) == 1
    assert items[0]["tsr_exists"] is True

    dl_resp = client.get(f"/api/cases/{case['case_id']}/timestamps/{items[0]['id']}/download")
    assert dl_resp.status_code == 200
    assert dl_resp.content == granted_tsr
