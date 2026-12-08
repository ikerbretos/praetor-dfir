"""Pruebas unitarias de la Fase 6: Sistema de Plugins Extensible (YAML + Python + API)."""

from pathlib import Path

from fastapi.testclient import TestClient

from backend.core.case_manager import CaseManager
from backend.main import app
from backend.modules.registry import PluginRegistry, reload_custom_plugins


def test_custom_yaml_plugin_autodetect_and_execution(tmp_path: Path) -> None:
    reg = PluginRegistry(global_db_path=tmp_path / "reg.db")
    loaded = reload_custom_plugins(reg)
    assert "ejemplo_custom_csv" in loaded

    plugin = reg.get("ejemplo_custom_csv")
    assert plugin is not None

    mgr = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "reg.db")
    case = mgr.create_case("EXP-2026-P6", "Test Plugin YAML", "Perito")
    res = plugin.run(
        case_db_path=Path(case["db_path"]),
        evidence_path=tmp_path,
        output_dir=tmp_path / "out",
        actor="Perito",
    )
    assert res.success is True
    assert res.records_ingested == 1


def test_custom_plugin_upload_and_reload_api() -> None:
    client = TestClient(app)
    r_reload = client.post("/api/modules/reload")
    assert r_reload.status_code == 200
    assert "ejemplo_custom_csv" in r_reload.json()["reloaded"]

    r_custom = client.get("/api/modules/custom")
    assert r_custom.status_code == 200
    assert any(m["module_id"] == "ejemplo_custom_csv" for m in r_custom.json())

    # Validación de esquema YAML inválido
    bad = client.post(
        "/api/modules/custom/upload",
        json={"filename": "invalido.yaml", "content": "foo: bar"},
    )
    assert bad.status_code == 422
