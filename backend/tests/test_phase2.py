"""Pruebas unitarias de la Fase 2: Parsers forenses, FTS5, Registro completo y Correlador."""

import json
import sqlite3
from pathlib import Path

from backend.core.case_manager import CaseManager
from backend.core.correlator import IncidentCorrelator
from backend.core.database import get_case_db
from backend.modules.browsers_mail_meta import EmailParserPlugin, ExifToolPlugin, FirefoxPlugin
from backend.modules.carving import BulkExtractorPlugin
from backend.modules.common import insert_artifacts_batch
from backend.modules.evidence_tsk import EvidenceTSKPlugin
from backend.modules.ez_tools import MFTECmdPlugin
from backend.modules.memory_mobile import Volatility3Plugin
from backend.modules.registry import plugin_registry
from backend.modules.threat_detection import HayabusaPlugin


def _new_case_db(tmp_path: Path) -> Path:
    mgr = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "cases" / "reg.db")
    case = mgr.create_case("EXP-2026-P2", "Test Fase 2", "Perito")
    return Path(case["db_path"])


def test_all_builtin_plugins_registered() -> None:
    statuses = plugin_registry.list_statuses()
    ids = {s["module_id"] for s in statuses}
    expected = {
        "tsk_evidence", "mftecmd", "rbcmd", "lecmd", "jlecmd", "sbecmd",
        "recmd", "wxtcmd", "pecmd", "amcacheparser", "appcompatcache", "srumecmd",
        "evtxecmd", "photorec", "bulk_extractor", "hayabusa", "chainsaw", "yara",
        "hindsight", "firefox_native", "email_parser", "exiftool", "plaso",
        "volatility3", "aleapp", "ileapp", "linux_artifacts", "dissect_runner", "mac_apt",
    }
    assert expected.issubset(ids)
    assert "kape" not in ids


def test_ez_hayabusa_exif_vol_bulk_parsers(tmp_path: Path) -> None:
    case_db = _new_case_db(tmp_path)

    # 1. MFTECmd CSV
    mft_dir = tmp_path / "mft"
    mft_dir.mkdir()
    (mft_dir / "mft.csv").write_text(
        "Created0x10,ParentPath,FileName,FileSize\n2026-12-01T10:00:00Z,C:\\Users\\Alice,secretos.xlsx,1024\n",
        encoding="utf-8",
    )
    count_mft, _ = MFTECmdPlugin().ingest_csvs(case_db, mft_dir)
    assert count_mft == 1

    # 2. Hayabusa CSV
    haya_csv = tmp_path / "hayabusa.csv"
    haya_csv.write_text(
        "Timestamp,RuleTitle,Level,Computer,Details,EvtxFile\n2026-12-01T10:05:00Z,Security Log Cleared,critical,PC-01,Event 1102,Security.evtx\n",
        encoding="utf-8",
    )
    assert HayabusaPlugin.ingest_csv(case_db, haya_csv) == 1

    # 3. ExifTool JSON
    exif_json = json.dumps([{"SourceFile": "C:/docs/contrato.pdf", "Author": "Juan", "CreateDate": "2026:12:01 09:00:00"}])
    assert ExifToolPlugin.ingest_json_text(case_db, exif_json) == 1

    # 4. Volatility 3 JSON
    vol_json = json.dumps([{"ImageFileName": "mimikatz.exe", "PID": 4412, "CreateTime": "2026-12-01T10:10:00Z"}])
    assert Volatility3Plugin.ingest_vol_json(case_db, vol_json, "windows.malfind") == 1

    # 5. Bulk Extractor
    bulk_dir = tmp_path / "bulk"
    bulk_dir.mkdir()
    (bulk_dir / "email.txt").write_text("# comment\n1024\tfuga@empresa.es\n", encoding="utf-8")
    bulk_rows = BulkExtractorPlugin.parse_feature_files(bulk_dir)
    assert len(bulk_rows) == 1

    # Verificar FTS5
    with get_case_db(case_db) as conn:
        fts_hits = conn.execute("SELECT * FROM artifacts_fts WHERE artifacts_fts MATCH 'secretos'").fetchall()
        assert len(fts_hits) == 1


def test_firefox_email_and_tsk_native_parsers(tmp_path: Path) -> None:
    case_db = _new_case_db(tmp_path)

    # Firefox places.sqlite
    places = tmp_path / "places.sqlite"
    conn = sqlite3.connect(str(places))
    conn.execute("CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT)")
    conn.execute("CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER)")
    conn.execute("INSERT INTO moz_places VALUES (1, 'https://wetransfer.com/upload', 'WeTransfer')")
    conn.execute("INSERT INTO moz_historyvisits VALUES (1, 1, 1764583200000000)")
    conn.commit()
    conn.close()
    assert FirefoxPlugin.ingest_places_sqlite(case_db, places) == 1

    # EML
    eml = tmp_path / "test.eml"
    eml.write_text("From: a@b.com\nTo: c@d.com\nSubject: Datos 2026\nDate: Mon, 01 Dec 2026 10:00:00 +0000\n\nHola", encoding="utf-8")
    res_eml = EmailParserPlugin().run(case_db, eml, tmp_path / "out")
    assert res_eml.success and res_eml.records_ingested == 1

    # TSK fallback directory
    ev_dir = tmp_path / "mounted"
    ev_dir.mkdir()
    (ev_dir / "doc.txt").write_text("contenido", encoding="utf-8")
    res_tsk = EvidenceTSKPlugin().run(case_db, ev_dir, tmp_path / "out")
    assert res_tsk.success and res_tsk.records_ingested == 1


def test_correlator_all_rules(tmp_path: Path) -> None:
    case_db = _new_case_db(tmp_path)
    insert_artifacts_batch(
        case_db,
        [
            {
                "artifact_type": "registry",
                "source_module": "recmd",
                "timestamp_utc": "2026-12-01T10:00:00Z",
                "path": "SYSTEM\\CurrentControlSet\\Enum\\USBSTOR\\Kingston",
                "name": "USBSTOR",
                "summary": "USB Kingston conectado",
            },
            {
                "artifact_type": "lnk_file",
                "source_module": "lecmd",
                "timestamp_utc": "2026-12-01T10:02:00Z",
                "path": "E:\\Clientes_2026.xlsx",
                "name": "Clientes_2026.lnk",
                "summary": "Acceso a Clientes_2026.xlsx",
            },
            {
                "artifact_type": "prefetch",
                "source_module": "pecmd",
                "timestamp_utc": "2026-12-01T10:05:00Z",
                "path": "C:\\Tools\\ccleaner64.exe",
                "name": "CCLEANER64.EXE",
                "summary": "Ejecución CCleaner",
            },
            {
                "artifact_type": "browser_history",
                "source_module": "hindsight",
                "timestamp_utc": "2026-12-01T10:08:00Z",
                "path": "https://mega.nz/file/abc",
                "name": "MEGA",
                "summary": "Subida a mega.nz",
            },
            {
                "artifact_type": "yara_match",
                "source_module": "yara",
                "timestamp_utc": "2026-12-01T10:09:00Z",
                "path": "C:\\Temp\\payload.exe",
                "name": "APT_Exfil_Rule",
                "summary": "Coincidencia YARA APT_Exfil_Rule",
                "severity": "high",
            },
        ],
    )

    alerts = IncidentCorrelator(case_db).run_all(actor="test")
    rule_names = {a["rule_name"] for a in alerts}
    assert "CORR_USB_EXFILTRATION" in rule_names
    assert "CORR_ANTI_FORENSICS" in rule_names
    assert "CORR_SUSPICIOUS_WEB_CLOUD" in rule_names
    assert "ELEV_YARA_MATCH" in rule_names
