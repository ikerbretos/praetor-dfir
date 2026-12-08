"""Pruebas unitarias de la Fase 4: Endpoint POST /api/cases/demo aislado."""

from pathlib import Path
from fastapi.testclient import TestClient

from backend.core.case_manager import CaseManager
from backend.main import app


def test_demo_case_endpoint(tmp_path: Path, monkeypatch) -> None:
    from backend.api import analysis as api_analysis, cases as api_cases

    iso_mgr = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "cases" / "reg.db")
    monkeypatch.setattr(api_cases, "case_manager", iso_mgr)
    monkeypatch.setattr(api_analysis, "case_manager", iso_mgr)

    client = TestClient(app)
    resp = client.post("/api/cases/demo")
    assert resp.status_code == 201
    case = resp.json()
    assert case["case_number"] == "CASO-2026-114"
    cid = case["case_id"]

    ev = client.get(f"/api/cases/{cid}/evidences")
    assert ev.status_code == 200
    assert len(ev.json()) == 1
    assert ev.json()[0]["integrity_status"] == "verified"

    art = client.get(f"/api/cases/{cid}/artifacts")
    assert art.status_code == 200
    assert art.json()["total"] >= 10

    alerts = client.get(f"/api/cases/{cid}/alerts")
    assert alerts.status_code == 200
    assert alerts.json()["total"] >= 3


def test_ai_settings_persistence(tmp_path: Path, monkeypatch) -> None:
    from backend.core import database as db_mod
    monkeypatch.setattr(db_mod.settings, "global_db_path", tmp_path / "reg.db")
    client = TestClient(app)

    r_get = client.get("/api/settings/ai")
    assert r_get.status_code == 200
    assert r_get.json()["ai_provider"] == "ollama"

    r_put = client.put(
        "/api/settings/ai",
        json={"mode": "ollama", "model_name": "qwen2.5:3b", "ollama_url": "http://localhost:11434", "gguf_path": ""},
    )
    assert r_put.status_code == 200
    assert client.get("/api/settings/ai").json()["mode"] == "ollama"


def test_evidences_and_selective_run_modules(tmp_path: Path, monkeypatch) -> None:
    from backend.api import cases as api_cases, ws as api_ws

    iso_mgr = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "cases" / "reg.db")
    monkeypatch.setattr(api_cases, "case_manager", iso_mgr)
    monkeypatch.setattr(api_ws, "case_manager", iso_mgr)

    client = TestClient(app)
    c = client.post("/api/cases", json={"case_number": "EXP-SEL-01", "title": "Selectivo", "examiner": "Perito"}).json()
    cid = c["case_id"]

    ev_dir = tmp_path / "ev_folder"
    ev_dir.mkdir()
    (ev_dir / "archivo.txt").write_text("hola", encoding="utf-8")

    r_ev = client.post(
        f"/api/cases/{cid}/evidences",
        json={"name": "Carpeta Test", "source_path": str(ev_dir), "evidence_type": "folder", "actor": "Perito"},
    )
    assert r_ev.status_code == 201
    ev_id = r_ev.json()["evidence_id"]

    r_list = client.get(f"/api/cases/{cid}/evidences")
    assert r_list.status_code == 200
    assert len(r_list.json()) == 1

    r_run = client.post(
        f"/api/cases/{cid}/run-modules",
        json={"evidence_id": ev_id, "selected_modules": ["tsk_evidence"], "actor": "Perito"},
    )
    assert r_run.status_code == 200
    assert r_run.json()["selected_modules"] == ["tsk_evidence"]
