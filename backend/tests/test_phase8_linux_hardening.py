"""Pruebas de endurecimiento Linux, E01 multisegmento, Dissect y Firefox multiplataforma."""

from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from types import SimpleNamespace
from unittest.mock import patch

from backend.core.case_manager import CaseManager
from backend.core.database import get_case_db
from backend.modules.browsers_mail_meta import FirefoxPlugin
from backend.modules.dissect_runner import DissectRunnerPlugin
from backend.modules.evidence_tsk import EvidenceTSKPlugin
from backend.modules.linux_artifacts import LinuxArtifactsPlugin


def test_e01_uses_pyewf_glob_and_reports_missing_segment_file(tmp_path: Path) -> None:
    cm = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "global.db")
    case = cm.create_case("E01 Multisegment", "Test", "Perito")
    case_db = Path(case["db_path"])
    e01 = tmp_path / "disk.E01"
    e01.write_bytes(b"EVF")
    ev_id = cm.register_evidence(case["case_id"], e01.name, str(e01), "disk_image", actor="Perito")["evidence_id"]

    glob_calls: list[str] = []

    class FakePytsk3:
        TSK_IMG_TYPE_EXTERNAL = 0
        class Img_Info:
            pass

    class FakePyewf:
        @staticmethod
        def glob(path: str):
            glob_calls.append(path)
            return [path, str(tmp_path / "disk.E02")]

        class handle:
            def open(self, _files):
                raise OSError("libewf_handle_open: missing segment file disk.E02")

            def close(self):
                pass

    def fake_import(name: str):
        if name == "pytsk3":
            return FakePytsk3
        if name == "pyewf":
            return FakePyewf
        raise ImportError(name)

    with patch("backend.modules.evidence_tsk.importlib.import_module", side_effect=fake_import):
        res = EvidenceTSKPlugin().run(case_db, e01, tmp_path / "out", evidence_id=ev_id)

    assert glob_calls == [str(e01)]
    assert res.success is False
    assert "Imagen E01 incompleta" in res.error_message
    assert "segmento" in res.error_message


def test_linux_artifacts_excludes_man_pages_and_parses_real_artifacts_without_fake_dates(tmp_path: Path) -> None:
    cm = CaseManager(cases_dir=tmp_path / "cases2", global_db_path=tmp_path / "global2.db")
    case = cm.create_case("Linux Hardening", "Ubuntu/RHEL", "Perito")
    case_db = Path(case["db_path"])

    ev = tmp_path / "linux_root"
    (ev / "usr" / "share" / "man" / "man1").mkdir(parents=True)
    (ev / "usr" / "share" / "man" / "man1" / "crontab.1.gz").write_bytes(b"fake man gz")

    (ev / "etc" / "cron.d").mkdir(parents=True)
    (ev / "etc" / "cron.d" / "backdoor").write_text("* * * * * root /tmp/evil.sh\n", encoding="utf-8")

    (ev / "home" / "tracy" / ".local" / "share" / "Trash" / "info").mkdir(parents=True)
    (ev / "home" / "tracy" / ".bash_history").write_text("whoami\ncat /etc/shadow\n", encoding="utf-8")
    (ev / "home" / "tracy" / ".local" / "share" / "Trash" / "info" / "secret.txt.trashinfo").write_text(
        "[Trash Info]\nPath=/home/tracy/secret.txt\nDeletionDate=2024-05-12T10:15:30\n",
        encoding="utf-8",
    )

    (ev / "var" / "log").mkdir(parents=True)
    (ev / "var" / "log" / "auth.log").write_text(
        "2024-05-12T11:00:00Z host sshd[123]: Accepted publickey for tracy\n",
        encoding="utf-8",
    )

    ev_id = cm.register_evidence(case["case_id"], "linux_root", str(ev), "mounted_dir", actor="Perito")["evidence_id"]
    res = LinuxArtifactsPlugin().run(case_db, ev, tmp_path / "out", evidence_id=ev_id)
    assert res.success is True
    assert res.records_ingested >= 5

    with get_case_db(case_db) as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM artifacts WHERE source_module = 'linux_artifacts'").fetchall()]

    paths = [r["path"] for r in rows]
    assert not any("man1" in p or "crontab.1.gz" in p for p in paths)
    assert any("backdoor" in p for p in paths)
    assert any(".bash_history" in p for p in paths)
    assert any("secret.txt" in p for p in paths)
    assert any("auth.log" in p for p in paths)
    assert all(r["timestamp_utc"] != "2026-01-01T00:00:00Z" for r in rows)


def test_dissect_skips_empty_default_profile_and_no_fake_dates(tmp_path: Path) -> None:
    cm = CaseManager(cases_dir=tmp_path / "cases3", global_db_path=tmp_path / "global3.db")
    case = cm.create_case("Dissect Empty", "Test", "Perito")
    case_db = Path(case["db_path"])
    ev = tmp_path / "empty_disk.dd"
    ev.write_bytes(b"RAW")
    ev_id = cm.register_evidence(case["case_id"], ev.name, str(ev), "disk_image", actor="Perito")["evidence_id"]

    fake_target = SimpleNamespace(os="default", hostname="", version="")
    with patch("dissect.target.Target.open", return_value=fake_target):
        res = DissectRunnerPlugin().run(case_db, ev, tmp_path / "out", evidence_id=ev_id)

    assert res.skipped is True
    with get_case_db(case_db) as conn:
        rows = conn.execute("SELECT summary, timestamp_utc FROM artifacts WHERE source_module = 'dissect_runner'").fetchall()
    assert len(rows) == 0


def test_firefox_native_detects_places_sqlite_in_linux_mozilla_profile(tmp_path: Path) -> None:
    cm = CaseManager(cases_dir=tmp_path / "cases4", global_db_path=tmp_path / "global4.db")
    case = cm.create_case("Firefox Linux", "Test", "Perito")
    case_db = Path(case["db_path"])

    prof = tmp_path / "extracted" / "ev1" / "home" / "tracy" / ".mozilla" / "firefox" / "abc123.default-release"
    prof.mkdir(parents=True)
    places = prof / "places.sqlite"
    with sqlite3.connect(places) as conn:
        conn.execute("CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT)")
        conn.execute("CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER)")
        conn.execute("INSERT INTO moz_places (id, url, title) VALUES (1, 'https://ubuntu.com', 'Ubuntu')")
        ts_us = int(datetime(2024, 5, 12, 12, 0, 0, tzinfo=timezone.utc).timestamp() * 1_000_000)
        conn.execute("INSERT INTO moz_historyvisits (id, place_id, visit_date) VALUES (1, 1, ?)", (ts_us,))

    ev_id = cm.register_evidence(case["case_id"], "extracted", str(tmp_path / "extracted"), "mounted_dir", actor="Perito")["evidence_id"]
    res = FirefoxPlugin().run(case_db, tmp_path / "extracted", tmp_path / "out", evidence_id=ev_id)
    assert res.success is True
    assert res.records_ingested == 1

    with get_case_db(case_db) as conn:
        art = conn.execute("SELECT path, timestamp_utc FROM artifacts WHERE source_module = 'firefox_native'").fetchone()
    assert art["path"] == "https://ubuntu.com"
    assert art["timestamp_utc"].startswith("2024-05-12T12:00:00")
