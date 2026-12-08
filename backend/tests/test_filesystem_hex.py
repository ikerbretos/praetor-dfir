from pathlib import Path
from fastapi.testclient import TestClient

from backend.api import filesystem as fs_api
from backend.core.case_manager import CaseManager
from backend.main import app


def test_filesystem_tree_and_hex(tmp_path: Path, monkeypatch) -> None:
    cm = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "global.db")
    monkeypatch.setattr(fs_api, "case_manager", cm)

    case = cm.create_case("EXP-FS", "Test Filesystem", "Perito")
    ev_dir = tmp_path / "evidence_src"
    (ev_dir / "Users" / "Alice").mkdir(parents=True)
    sample_file = ev_dir / "Users" / "Alice" / "secret.bin"
    sample_file.write_bytes(b"HEADER_MAGIC_1234" + b"\x00\x01\x02\x03" * 20)

    ev = cm.register_evidence(case["case_id"], "WinDisk", str(ev_dir), "directory", "Perito")
    client = TestClient(app)

    r_tree = client.get(f"/api/cases/{case['case_id']}/filesystem/tree?evidence_id={ev['evidence_id']}&path=/Users/Alice")
    assert r_tree.status_code == 200
    tree_data = r_tree.json()
    assert any(e["name"] == "secret.bin" and e["type"] == "file" for e in tree_data["entries"])

    r_hex = client.get(
        f"/api/cases/{case['case_id']}/filesystem/hex?evidence_id={ev['evidence_id']}&path=/Users/Alice/secret.bin&offset=0&length=4096"
    )
    assert r_hex.status_code == 200
    hex_data = r_hex.json()
    assert hex_data["total_size"] == sample_file.stat().st_size
    assert "HEADER_MAGIC_1234" in hex_data["strings"]
    assert len(hex_data["sha256"]) == 64
    assert len(hex_data["hex_lines"]) > 0

    # Path traversal blocked
    r_bad = client.get(f"/api/cases/{case['case_id']}/filesystem/hex?evidence_id={ev['evidence_id']}&path=../../etc/passwd")
    assert r_bad.status_code in (400, 404)
