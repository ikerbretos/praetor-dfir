"""Pruebas unitarias de la Fase 3: Consultas FTS5, Bookmarks CRUD, IA Local e Informes PDF/DOCX."""

from pathlib import Path

from fastapi.testclient import TestClient

from backend.core.ai_reporter import generate_executive_summary, get_executive_summary, save_executive_summary
from backend.core.case_manager import CaseManager
from backend.core.report_generator import ReportGenerator, to_dual_timestamp
from backend.main import app
from backend.modules.common import insert_alerts_batch, insert_artifacts_batch


def test_bookmarks_crud_and_paginated_fts_api(tmp_path: Path, monkeypatch) -> None:
    from backend.api import analysis as api_analysis, cases as api_cases
    iso_mgr = CaseManager(cases_dir=tmp_path / 'cases', global_db_path=tmp_path / 'cases' / 'reg.db')
    monkeypatch.setattr(api_cases, 'case_manager', iso_mgr)
    monkeypatch.setattr(api_analysis, 'case_manager', iso_mgr)
    client = TestClient(app)
    resp = client.post(
        "/api/cases",
        json={"case_number": "EXP-2026-P3", "title": "Caso Informes", "examiner": "Perito P3"},
    )
    assert resp.status_code == 201
    case_id = resp.json()["case_id"]
    db_path = Path(resp.json()["db_path"])

    insert_artifacts_batch(
        db_path,
        [
            {
                "artifact_type": "lnk_file",
                "source_module": "lecmd",
                "timestamp_utc": "2026-12-01T12:00:00Z",
                "path": "E:\\Nomina_Confidencial.xlsx",
                "name": "Nomina_Confidencial.xlsx",
                "summary": "Acceso a Nomina_Confidencial.xlsx en USB",
            }
        ],
    )

    # Consulta paginada + FTS5
    q_art = client.get(f"/api/cases/{case_id}/artifacts?q=Nomina_Confidencial&page=1&page_size=10")
    assert q_art.status_code == 200
    assert q_art.json()["total"] == 1

    q_tl = client.get(f"/api/cases/{case_id}/timeline?q=USB")
    assert q_tl.status_code == 200
    assert q_tl.json()["total"] == 1

    # Bookmarks CRUD
    bm_create = client.post(
        f"/api/cases/{case_id}/bookmarks",
        json={"target_type": "artifact", "target_id": "1", "title": "Archivo clave", "notes": "Copiado a USB"},
    )
    assert bm_create.status_code == 201
    bm_id = bm_create.json()["id"]

    bm_upd = client.patch(f"/api/cases/{case_id}/bookmarks/{bm_id}", json={"notes": "Confirmado en USB"})
    assert bm_upd.status_code == 200
    assert bm_upd.json()["notes"] == "Confirmado en USB"

    bm_list = client.get(f"/api/cases/{case_id}/bookmarks")
    assert len(bm_list.json()) == 1

    bm_del = client.delete(f"/api/cases/{case_id}/bookmarks/{bm_id}")
    assert bm_del.status_code == 204


def test_ai_reporter_fallback_and_pdf_docx_export(tmp_path: Path) -> None:
    mgr = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "cases" / "reg.db")
    case = mgr.create_case("EXP-2026-UNE", "Pericial UNE 71506", "Perito Judicial", requester="Juzgado 3")
    db_path = Path(case["db_path"])

    insert_alerts_batch(
        db_path,
        [
            {
                "severity": "critical",
                "rule_name": "CORR_USB_EXFILTRATION",
                "category": "exfiltration",
                "title": "Exfiltración USB",
                "description": "Copia a Kingston USB",
                "timestamp_utc": "2026-12-01T10:00:00Z",
            }
        ],
    )

    ai_res = generate_executive_summary(db_path, backend="auto", ollama_url="http://127.0.0.1:19999", actor="Perito Judicial")
    assert len(ai_res["text"]) > 20
    assert ai_res["backend_used"] == "deterministic_fallback" or ai_res["backend_used"].startswith(("ollama:", "gemini:", "openai_compatible:"))

    save_executive_summary(db_path, "Resumen validado por el perito.", actor="Perito Judicial")
    assert get_executive_summary(db_path) == "Resumen validado por el perito."

    utc_s, mad_s = to_dual_timestamp("2026-12-01T10:00:00Z")
    assert "UTC" in utc_s
    assert "CET" in mad_s or "CEST" in mad_s or "+01" in mad_s

    gen = ReportGenerator(db_path)
    pdf_path = gen.export_pdf(tmp_path / "informe.pdf", actor="Perito Judicial")
    docx_path = gen.export_docx(tmp_path / "informe.docx", actor="Perito Judicial")

    assert pdf_path.is_file() and pdf_path.stat().st_size > 500
    assert docx_path.is_file() and docx_path.stat().st_size > 1000





def test_ai_context_filters_noise_and_groups_recycle_bin(tmp_path: Path) -> None:
    from backend.core.ai_reporter import build_case_context_json

    mgr = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "cases" / "reg.db")
    case = mgr.create_case("EXP-2026-NOISE", "Test Anti-Ruido", "Perito")
    db_path = Path(case["db_path"])

    insert_artifacts_batch(
        db_path,
        [
            {"artifact_type": "filesystem_entry", "source_module": "tsk_evidence", "timestamp_utc": "2026-12-01T08:00:00Z", "path": "C:/Windows/System32/WatUX.exe", "name": "WatUX.exe", "summary": "WatUX.exe"},
            {"artifact_type": "filesystem_entry", "source_module": "tsk_evidence", "timestamp_utc": "2026-12-01T08:01:00Z", "path": "C:/Windows/WinSxS/wuident.txt", "name": "wuident.txt", "summary": "wuident.txt"},
            {"artifact_type": "recycle_bin", "source_module": "tsk_evidence", "timestamp_utc": "2026-12-01T09:00:00Z", "path": "C:/$RECYCLE.BIN/S-1-5-21/New Price List.txt", "name": "New Price List.txt", "summary": "C:/$RECYCLE.BIN/S-1-5-21/New Price List.txt (175 bytes)"},
        ],
    )

    ctx = build_case_context_json(db_path)
    assert "Archivos Eliminados" in ctx["categorias_activas"] and any("New Price List.txt" in x for x in ctx["categorias_activas"]["Archivos Eliminados"])
    all_ctx_str = str(ctx)
    assert "WatUX.exe" not in all_ctx_str
    assert "wuident.txt" not in all_ctx_str




def test_dynamic_plugin_metadata_in_ai_reporter(tmp_path: Path) -> None:
    from typing import Any
    from backend.core.ai_reporter import build_case_context_json, generate_executive_summary
    from backend.modules.base import ForensicPlugin, PluginRunResult
    from backend.modules.registry import plugin_registry

    class TelegramMockPlugin(ForensicPlugin):
        module_id = "telegram_mock"
        name = "Telegram Desktop Mock"
        category = "messaging"
        report_category = "Mensajería Instantánea"
        report_priority = 2
        is_raw_filesystem = False

        def run(self, case_db_path: Path, evidence_path: Path, output_dir: Path, actor: str = "system", **kwargs: Any) -> PluginRunResult:
            return PluginRunResult(module_id=self.module_id, success=True)

    plugin_registry.register(TelegramMockPlugin())

    mgr = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "cases" / "reg.db")
    case = mgr.create_case("EXP-2026-DYN", "Test Dinámico", "Perito")
    db_path = Path(case["db_path"])

    insert_artifacts_batch(
        db_path,
        [
            {
                "artifact_type": "telegram_msg",
                "source_module": "telegram_mock",
                "timestamp_utc": "2026-12-01T14:30:00Z",
                "path": "C:/Users/Jimmy/AppData/Roaming/Telegram Desktop/tdata",
                "name": "Chat privado",
                "user": "Jimmy",
                "summary": "Envió archivo tarifas_2026.xlsx por Telegram",
            }
        ],
    )

    ctx = build_case_context_json(db_path)
    assert "Mensajería Instantánea" in ctx["categorias_activas"]
    assert any("tarifas_2026.xlsx" in p for p in ctx["categorias_activas"]["Mensajería Instantánea"])

    res = generate_executive_summary(db_path, backend="auto", ollama_url="http://127.0.0.1:19999")
    assert "## Mensajería Instantánea" in res["text"]




def test_dynamic_8block_pdf_single_and_multi_categories(tmp_path: Path) -> None:
    from typing import Any
    from backend.modules.base import ForensicPlugin, PluginRunResult
    from backend.modules.registry import plugin_registry

    class SignalMockPlugin(ForensicPlugin):
        module_id = "signal_mock"
        name = "Signal Desktop Mock"
        category = "messaging"
        report_category = "Mensajería Cifrada"
        report_priority = 2

        def run(self, case_db_path: Path, evidence_path: Path, output_dir: Path, actor: str = "system", **kwargs: Any) -> PluginRunResult:
            return PluginRunResult(module_id=self.module_id, success=True)

    plugin_registry.register(SignalMockPlugin())

    mgr = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "cases" / "reg.db")
    # 1) PDF con 1 sola categoría (plugin ficticio)
    c1 = mgr.create_case("EXP-1CAT", "Solo 1 Categoría", "Perito")
    db1 = Path(c1["db_path"])
    insert_artifacts_batch(db1, [
        {"artifact_type": "signal_msg", "source_module": "signal_mock", "timestamp_utc": "2026-12-01T10:00:00Z", "path": "Signal/msg1", "name": "msg1", "user": "Ana", "summary": "Mensaje cifrado enviado"}
    ])
    pdf1 = ReportGenerator(db1).export_pdf(tmp_path / "single_cat.pdf")
    assert pdf1.is_file() and pdf1.stat().st_size > 1000

    # 2) PDF con varias categorías y varios días (activa gráficos matplotlib)
    c2 = mgr.create_case("EXP-MCAT", "Múltiples Categorías", "Perito")
    db2 = Path(c2["db_path"])
    insert_artifacts_batch(db2, [
        {"artifact_type": "signal_msg", "source_module": "signal_mock", "timestamp_utc": "2026-12-01T10:00:00Z", "path": "Signal/msg1", "name": "msg1", "user": "Ana", "summary": "Mensaje 1"},
        {"artifact_type": "recycle_bin", "source_module": "rbcmd", "timestamp_utc": "2026-12-02T11:00:00Z", "path": "C:/Users/Ana/secret.docx", "name": "secret.docx", "user": "Ana", "summary": "Eliminado secret.docx"},
    ])
    pdf2 = ReportGenerator(db2).export_pdf(tmp_path / "multi_cat.pdf")
    assert pdf2.is_file() and pdf2.stat().st_size > 5000


def test_ai_provider_none_and_unreachable_fallback(tmp_path: Path) -> None:
    mgr = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "cases" / "reg.db")
    case = mgr.create_case("EXP-NONE", "Test Sin IA", "Perito")
    db_path = Path(case["db_path"])
    insert_artifacts_batch(
        db_path,
        [{"artifact_type": "recycle_bin", "source_module": "rbcmd", "timestamp_utc": "2026-12-01T10:00:00Z", "path": "C:/Users/Ana/doc.pdf", "name": "doc.pdf", "user": "Ana", "summary": "Eliminado doc.pdf"}],
    )

    # 1) ai_provider == "none"
    res_none = generate_executive_summary(db_path, backend="none")
    assert res_none["backend_used"] == "determinista_sin_ia"
    assert "Generación determinista local" in res_none["generation_mode"]
    assert "Archivos Eliminados" in res_none["text"]

    # 2) Fallback limpio cuando el proveedor externo/local no responde
    res_fail = generate_executive_summary(db_path, backend="openai_compatible", ollama_model="gpt-4o-mini", ollama_url="http://127.0.0.1:19999")
    assert res_fail["backend_used"] == "deterministic_fallback"
    assert res_fail["warning"] != ""
    assert "Archivos Eliminados" in res_fail["text"]


def test_structural_sanitization_dedup_and_no_raw_json(tmp_path: Path) -> None:
    from backend.core.report_analytics import build_dynamic_case_analytics

    mgr = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "cases" / "reg.db")
    case = mgr.create_case("EXP-CLEAN", "Test Saneamiento", "Perito")
    db_path = Path(case["db_path"])

    insert_artifacts_batch(
        db_path,
        [
            # 1) Sin fecha válida -> descartar
            {"artifact_type": "recycle_bin", "source_module": "rbcmd", "timestamp_utc": "", "path": "C:/Users/Ana/a.txt", "name": "a.txt", "summary": "a.txt"},
            # 2) Nombre de módulo vacío sin contenido -> descartar
            {"artifact_type": "registry", "source_module": "recmd", "timestamp_utc": "2026-12-01T10:00:00Z", "path": "", "name": "recmd", "summary": "recmd:"},
            # 3) Ruido Windows y metadatos NTFS -> descartar
            {"artifact_type": "filesystem_entry", "source_module": "tsk_evidence", "timestamp_utc": "2026-12-01T10:00:00Z", "path": "/c:/$MFT", "name": "$MFT", "summary": "$MFT"},
            {"artifact_type": "filesystem_entry", "source_module": "tsk_evidence", "timestamp_utc": "2026-12-01T10:00:00Z", "path": "/c:/$Extend/$RmMetadata/$TxfLog/log.txf", "name": "log.txf", "summary": "log.txf"},
            # 4) Registro válido DUPLICADO -> debe quedar solo 1
            {"artifact_type": "recycle_bin", "source_module": "rbcmd", "timestamp_utc": "2026-12-01T11:00:00Z", "path": "C:/Users/Ana/tarifas.xlsx", "name": "tarifas.xlsx", "user": "Ana", "summary": "Eliminado tarifas.xlsx"},
            {"artifact_type": "recycle_bin", "source_module": "rbcmd", "timestamp_utc": "2026-12-01T11:00:00Z", "path": "C:/Users/Ana/tarifas.xlsx", "name": "tarifas.xlsx", "user": "Ana", "summary": "Eliminado tarifas.xlsx"},
        ],
    )

    analytics = build_dynamic_case_analytics(db_path)
    assert len(analytics["active_categories"]) == 1
    assert analytics["active_categories"][0]["category"] == "Archivos Eliminados"
    assert analytics["active_categories"][0]["count"] == 2
    assert len(analytics["timeline"]) == 1

    res = generate_executive_summary(db_path, backend="none")
    assert "[{" not in res["text"]
    assert "## Archivos Eliminados\n### Archivos Eliminados" not in res["text"]
