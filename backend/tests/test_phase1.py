"""Pruebas unitarias de la Fase 1: BD, Gestor de Casos, Auditoría, Plugins y API."""

from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from backend.core.audit import get_audit_logs
from backend.core.case_manager import CaseManager
from backend.main import app
from backend.modules.base import ForensicPlugin, PluginRunResult
from backend.modules.registry import PluginRegistry


class DummyPlugin(ForensicPlugin):
    module_id = "dummy_python"
    name = "Dummy Python Tool"
    category = "test"
    description = "Plugin de prueba usando python"
    executable_name = "python"
    download_url = "https://www.python.org"
    version_args = ["--version"]

    def run(
        self,
        case_db_path: Path,
        evidence_path: Path,
        output_dir: Path,
        actor: str = "system",
        **kwargs: Any,
    ) -> PluginRunResult:
        return PluginRunResult(module_id=self.module_id, success=True)


def test_case_lifecycle_evidence_hashes_and_audit(tmp_path: Path) -> None:
    cases_dir = tmp_path / "cases"
    global_db = cases_dir / "registry.db"
    manager = CaseManager(cases_dir=cases_dir, global_db_path=global_db)

    case = manager.create_case(
        case_number="EXP-2026-001",
        title="Fuga de datos test",
        examiner="Perito Judicial",
        requester="Juzgado nº 1",
    )
    assert case["case_number"] == "EXP-2026-001"
    assert case["status"] == "open"
    assert Path(case["db_path"]).is_file()

    # Crear archivo de evidencia temporal
    ev_file = tmp_path / "evidencia.dd"
    ev_file.write_bytes(b"PRAETOR_DFIR_EVIDENCE_BYTES")

    ev = manager.register_evidence(
        case_id=case["case_id"],
        name="Disco Corporativo",
        source_path=str(ev_file),
        evidence_type="raw",
        actor="Perito Judicial",
    )
    assert ev["integrity_status"] == "verified"
    assert len(ev["md5"]) == 32
    assert len(ev["sha256"]) == 64
    assert len(ev["sha512"]) == 128

    logs = get_audit_logs(Path(case["db_path"]))
    actions = [entry["action"] for entry in logs]
    assert "case_created" in actions
    assert "evidence_registered" in actions


def test_plugin_registry(tmp_path: Path) -> None:
    registry = PluginRegistry(global_db_path=tmp_path / "registry.db")
    plugin = DummyPlugin()
    registry.register(plugin)

    statuses = registry.list_statuses()
    assert len(statuses) == 1
    assert statuses[0]["module_id"] == "dummy_python"
    assert statuses[0]["is_available"] is True
    assert "Python" in statuses[0]["version"]


def test_fastapi_health_and_modules() -> None:
    client = TestClient(app)
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json()["app"] == "PRAETOR DFIR"

    mods = client.get("/api/modules")
    assert mods.status_code == 200
    assert isinstance(mods.json(), list)
