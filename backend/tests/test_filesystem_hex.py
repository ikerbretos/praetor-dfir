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


def _build_synthetic_fat12_image(dest: Path, filename: str = "REPORT.TXT", content: bytes = b"PRAETOR_FAT12_REAL_EVIDENCE_2026") -> Path:
    """Construye una imagen RAW FAT12 mínima 100% válida (1.44 MB) para pruebas reales con Dissect y TSK."""
    import struct

    sector_size = 512
    total_sectors = 2880
    buf = bytearray(total_sectors * sector_size)

    # Boot sector BPB FAT12 estándar (offsets 11..35)
    struct.pack_into("<3s8s", buf, 0, b"\xeb\x3c\x90", b"MSDOS5.0")
    struct.pack_into("<HBHBHHBHHHII", buf, 11, sector_size, 1, 1, 2, 224, total_sectors, 0xF0, 9, 18, 2, 0, 0)
    struct.pack_into("<BBBI11s8s", buf, 36, 0x00, 0, 0x29, 0x12345678, b"PRAETORVOL ", b"FAT12   ")
    buf[510] = 0x55
    buf[511] = 0xAA

    # FAT1 (sector 1) y FAT2 (sector 10): clúster 2 -> EOF (0xFFF)
    for fat_off in (512, 10 * 512):
        buf[fat_off : fat_off + 5] = b"\xf0\xff\xff\xff\x0f"

    # Root directory (sector 19 = offset 9728): entrada 8.3 de 32 bytes exactos para REPORT.TXT en clúster 2
    root_off = 19 * sector_size
    base, ext = (filename.upper().split(".", 1) + [""])[:2]
    name83 = base[:8].ljust(8).encode("ascii") + ext[:3].ljust(3).encode("ascii")
    struct.pack_into("<11sBBBHHHHHHHI", buf, root_off, name83, 0x20, 0, 0, 0, 0x5A21, 0x5A21, 0, 0, 0x5A21, 2, len(content))

    # Data area empieza en sector 33 (1 boot + 18 FAT + 14 root) -> clúster 2 está en sector 33
    data_off = 33 * sector_size
    buf[data_off : data_off + len(content)] = content

    dest.write_bytes(bytes(buf))
    return dest


def test_real_fat_raw_image_and_single_eml_filesystem_and_hex(tmp_path: Path, monkeypatch) -> None:
    import hashlib
    from backend.modules.evidence_tsk import EvidenceTSKPlugin

    cm = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "global.db")
    monkeypatch.setattr(fs_api, "case_manager", cm)

    case = cm.create_case("EXP-REAL-IMG", "Test FAT12 + EML", "Perito")
    raw_img = _build_synthetic_fat12_image(tmp_path / "usb_evidence.dd")
    ev_img = cm.register_evidence(case["case_id"], "usb_evidence.dd", str(raw_img), "raw", "Perito")

    eml_file = tmp_path / "phishing.eml"
    eml_bytes = b"From: ceo@evil.com\nTo: victim@corp.local\nSubject: Wire\n\nUrgent transfer\n"
    eml_file.write_bytes(eml_bytes)
    ev_eml = cm.register_evidence(case["case_id"], "phishing.eml", str(eml_file), "raw", "Perito")
    assert ev_eml["evidence_type"] == "email_eml"

    client = TestClient(app)

    # 1. Imagen RAW FAT12 real vía Dissect (sin extraer previamente)
    r_tree = client.get(f"/api/cases/{case['case_id']}/filesystem/tree?evidence_id={ev_img['evidence_id']}&path=/")
    assert r_tree.status_code == 200
    t_json = r_tree.json()
    assert t_json["source_mode"] in ("dissect_image", "tsk_cli_image")
    assert any(e["name"].upper() == "REPORT.TXT" for e in t_json["entries"])

    r_hex = client.get(f"/api/cases/{case['case_id']}/filesystem/hex?evidence_id={ev_img['evidence_id']}&path=/REPORT.TXT")
    assert r_hex.status_code == 200
    h_json = r_hex.json()
    assert "PRAETOR_FAT12_REAL_EVIDENCE_2026" in h_json["strings"]
    assert h_json["sha256"] == hashlib.sha256(b"PRAETOR_FAT12_REAL_EVIDENCE_2026").hexdigest()

    # 2. EvidenceTSKPlugin real sobre la imagen FAT12
    res = EvidenceTSKPlugin().run(Path(case["db_path"]), raw_img, tmp_path / "out", evidence_id=ev_img["evidence_id"])
    assert res.success is True
    assert res.records_ingested >= 1

    # 3. Archivo individual .eml en Visor FS + Hex
    r_eml_tree = client.get(f"/api/cases/{case['case_id']}/filesystem/tree?evidence_id={ev_eml['evidence_id']}&path=/")
    assert r_eml_tree.status_code == 200
    eml_tree = r_eml_tree.json()
    assert eml_tree["source_mode"] == "single_file"
    assert any(e["name"] == "phishing.eml" for e in eml_tree["entries"])

    r_eml_hex = client.get(f"/api/cases/{case['case_id']}/filesystem/hex?evidence_id={ev_eml['evidence_id']}&path=/phishing.eml")
    assert r_eml_hex.status_code == 200
    assert r_eml_hex.json()["sha256"] == hashlib.sha256(eml_bytes).hexdigest()


def test_os_profiles_semantic_version_and_live_binaries() -> None:
    import subprocess
    from backend.core.config import settings
    from backend.core.forensic_image import find_tsk_binary, hidden_subprocess_kwargs
    from backend.core.tool_installer import check_app_update, is_newer_version

    client = TestClient(app)
    assert settings.app_version == "1.1.0"
    assert is_newer_version("1.1.0", "v1.0.0") is False
    assert is_newer_version("v1.1.0", "v1.1.0") is False
    assert is_newer_version("1.1.0", "v1.2.0") is True

    # Perfiles rápidos por SO
    for fam, expected in (
        ("windows", "mftecmd"),
        ("linux", "linux_artifacts"),
        ("macos", "mac_apt"),
        ("email", "email_parser"),
    ):
        resp = client.get(f"/api/modules/recommended/{fam}")
        assert resp.status_code == 200
        assert expected in resp.json()["recommended_modules"]

    # Comprobar ejecución real de exiftool.exe y fls.exe si están en tools/
    from backend.core.tool_installer import get_tools_dir
    exif_exe = get_tools_dir() / "exiftool" / "exiftool.exe"
    if exif_exe.is_file():
        p = subprocess.run([str(exif_exe), "-ver"], capture_output=True, text=True, **hidden_subprocess_kwargs())
        assert p.returncode == 0 and p.stdout.strip()

    fls_exe = find_tsk_binary("fls")
    if fls_exe:
        p = subprocess.run([str(fls_exe), "-V"], capture_output=True, text=True, **hidden_subprocess_kwargs())
        assert p.returncode == 0 and "sleuth kit" in p.stdout.lower()
