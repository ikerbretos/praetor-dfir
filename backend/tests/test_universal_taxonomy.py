"""Pruebas de taxonomía canónica universal (Windows, Linux/Ubuntu y macOS), filtros anti-ruido y coherencia."""

from pathlib import Path

from backend.api.cases import get_case_stats
from backend.core.case_manager import CaseManager
from backend.core.report_analytics import build_dynamic_case_analytics, is_system_noise
from backend.core.taxonomy import CANONICAL_LABELS, classify_artifact
from backend.modules.common import insert_artifacts_batch


def test_classify_artifact_windows_linux_macos() -> None:
    # Windows
    assert classify_artifact("rbcmd", "recycle_bin", "windows") == "Archivos Eliminados"
    assert classify_artifact("recmd", "registry", "windows", r"SYSTEM\CurrentControlSet\Enum\USBSTOR\Kingston") == "Dispositivos USB y Almacenamiento"
    assert classify_artifact("pecmd", "prefetch", "windows") == "Ejecución, Comandos y Persistencia"
    assert classify_artifact("hayabusa", "sigma_detection", "windows") == "Logs, Red y Seguridad"
    assert classify_artifact("hindsight", "browser_history", "windows") == "Navegación Web y Descargas"
    assert classify_artifact("volatility3", "memory_windows_pslist", "windows") == "Memoria RAM y Móviles"

    # Linux
    assert classify_artifact("linux_artifacts", "recycle_bin", "linux", "/home/u/.local/share/Trash/info/a.trashinfo") == "Archivos Eliminados"
    assert classify_artifact("linux_artifacts", "usb_device", "linux", "usb-storage idVendor=0951") == "Dispositivos USB y Almacenamiento"
    assert classify_artifact("linux_artifacts", "linux_shell_history", "linux", "/home/u/.bash_history") == "Ejecución, Comandos y Persistencia"
    assert classify_artifact("linux_artifacts", "linux_log", "linux", "/var/log/auth.log") == "Logs, Red y Seguridad"
    assert classify_artifact("dissect_runner", "system_info", "linux", "ubuntu 22.04") == "Información del Sistema y Cuentas"

    # macOS (mac_apt)
    assert classify_artifact("mac_apt", "", "macos", "[TRASH] /Users/tracy/.Trash/secret.pdf") == "Archivos Eliminados"
    assert classify_artifact("mac_apt", "", "macos", "[SAFARI] https://apple.com") == "Navegación Web y Descargas"
    assert classify_artifact("mac_apt", "", "macos", "[BLUETOOTH] Magic Mouse") == "Dispositivos USB y Almacenamiento"
    assert classify_artifact("mac_apt", "", "macos", "[RECENTITEMS] doc.pdf") == "Documentos y Actividad de Usuario"
    assert classify_artifact("mac_apt", "", "macos", "[AUTOSTART] com.evil.plist") == "Ejecución, Comandos y Persistencia"
    assert classify_artifact("mac_apt", "", "macos", "[BASICINFO] OS 10.7.4") == "Información del Sistema y Cuentas"
    assert classify_artifact("mac_apt", "", "macos", "[IMESSAGE] chat.db") == "Correo y Comunicaciones"
    assert classify_artifact("mac_apt", "", "macos", "[IDEVICEINFO] iPhone") == "Memoria RAM y Móviles"


def test_os_sensitive_noise_filters() -> None:
    assert is_system_noise("/Users/tracy/Library/Safari/History.db", "History.db", target_os="macos") is False
    assert is_system_noise("/System/Library/Caches/com.apple.foo", "foo", target_os="macos") is True
    assert is_system_noise("/usr/share/man/man1/ls.1.gz", "ls.1.gz", target_os="linux") is True
    assert is_system_noise(r"C:\Windows\WinSxS\amd64_foo\bar.dll", "bar.dll", target_os="windows") is True


def test_analytics_preserves_null_timestamps_and_matches_dashboard_counts(tmp_path: Path, monkeypatch) -> None:
    from backend.api import cases as api_cases

    cm = CaseManager(cases_dir=tmp_path / "cases", global_db_path=tmp_path / "global.db")
    monkeypatch.setattr(api_cases, "case_manager", cm)

    for tos, mod, sample_rows in [
        (
            "windows",
            "recmd",
            [
                {"artifact_type": "recycle_bin", "source_module": "rbcmd", "timestamp_utc": None, "path": r"C:\$Recycle.Bin\$I123.txt", "name": "$I123.txt", "summary": "Eliminado", "raw": {}},
                {"artifact_type": "registry", "source_module": "recmd", "timestamp_utc": "2024-01-02T10:00:00Z", "path": r"USBSTOR\Disk", "name": "USBSTOR", "summary": "USB Kingston", "raw": {}},
            ],
        ),
        (
            "linux",
            "linux_artifacts",
            [
                {"artifact_type": "recycle_bin", "source_module": "linux_artifacts", "timestamp_utc": None, "path": "/home/u/.Trash/a.txt", "name": "a.txt", "summary": "Papelera", "raw": {}},
                {"artifact_type": "usb_device", "source_module": "linux_artifacts", "timestamp_utc": "2024-01-02T10:00:00Z", "path": "/var/log/kern.log", "name": "kern.log", "summary": "usb-storage idVendor=1234", "raw": {}},
            ],
        ),
        (
            "macos",
            "mac_apt",
            [
                {"artifact_type": "macos_artifact", "source_module": "mac_apt", "timestamp_utc": None, "path": "/Users/tracy/Library/Safari/History.db", "name": "History.db", "summary": "[SAFARI] Visita", "raw": {"report_category": "Artefactos macOS"}},
                {"artifact_type": "macos_artifact", "source_module": "mac_apt", "timestamp_utc": None, "path": "/Users/tracy/.Trash/old.pdf", "name": "old.pdf", "summary": "[TRASH] old.pdf", "raw": {"report_category": "Artefactos macOS"}},
                {"artifact_type": "macos_artifact", "source_module": "mac_apt", "timestamp_utc": None, "path": "/Library/Preferences/bt.plist", "name": "bt.plist", "summary": "[BLUETOOTH] Mouse", "raw": {}},
            ],
        ),
    ]:
        case = cm.create_case(f"Case {tos}", "Test", "Perito")
        db = Path(case["db_path"])
        with cm._connect() if hasattr(cm, "_connect") else open(Path(db), "rb"):
            pass
        from backend.core.database import get_case_db
        with get_case_db(db) as conn:
            conn.execute("INSERT OR REPLACE INTO case_metadata (key, value, updated_at_utc) VALUES ('target_os', ?, '2024-01-01T00:00:00Z')", (tos,))
        insert_artifacts_batch(db, sample_rows)

        analytics = build_dynamic_case_analytics(db)
        stats = get_case_stats(case["case_id"])
        assert len(analytics["active_categories"]) >= 2
        for c in analytics["active_categories"]:
            assert c["category"] in CANONICAL_LABELS
        total_from_analytics = sum(c["count"] for c in analytics["active_categories"])
        assert total_from_analytics == stats["total_artifacts"]
        assert stats["deleted_count"] == 1
        assert stats["usb_count"] == 1
