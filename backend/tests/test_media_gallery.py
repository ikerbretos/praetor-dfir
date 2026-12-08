from pathlib import Path
from fastapi.testclient import TestClient

from backend.api import filesystem as fs_api
from backend.api import media as media_api
from backend.core.case_manager import CaseManager
from backend.main import app


def test_media_gallery_and_metadata(tmp_path: Path, monkeypatch) -> None:
    cm = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "global.db")
    monkeypatch.setattr(media_api, "case_manager", cm)
    monkeypatch.setattr(fs_api, "case_manager", cm)

    case = cm.create_case("EXP-MED", "Test Media", "Perito")
    ev_dir = tmp_path / "ev_media"
    (ev_dir / "Pictures").mkdir(parents=True)

    # Create a real 1x1 PNG or JPEG using Pillow if available, else minimal PNG bytes
    img_path = ev_dir / "Pictures" / "photo.jpg"
    try:
        from PIL import Image
        Image.new("RGB", (32, 32), color=(20, 120, 220)).save(img_path, format="JPEG")
    except Exception:
        img_path.write_bytes(b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9")

    ev = cm.register_evidence(case["case_id"], "MediaDisk", str(ev_dir), "directory", "Perito")
    client = TestClient(app)

    r_list = client.get(f"/api/cases/{case['case_id']}/media?evidence_id={ev['evidence_id']}")
    assert r_list.status_code == 200
    data = r_list.json()
    assert data["total"] == 1
    assert data["items"][0]["name"] == "photo.jpg"

    r_thumb = client.get(
        f"/api/cases/{case['case_id']}/media/thumbnail?evidence_id={ev['evidence_id']}&path=/Pictures/photo.jpg"
    )
    assert r_thumb.status_code == 200
    assert len(r_thumb.content) > 0

    r_meta = client.get(
        f"/api/cases/{case['case_id']}/media/metadata?evidence_id={ev['evidence_id']}&path=/Pictures/photo.jpg"
    )
    assert r_meta.status_code == 200
    meta = r_meta.json()
    assert len(meta["sha256"]) == 64
    assert meta["name"] == "photo.jpg"
