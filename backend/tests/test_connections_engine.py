import json
from pathlib import Path

from backend.core.connections_engine import build_graph, get_node_details
from backend.core.database import init_case_db
from backend.modules.common import insert_artifacts_batch


def test_connections_windows_macos_linux(tmp_path: Path):
    db_path = tmp_path / "test_case.db"
    init_case_db(db_path)

    rows = [
        # Windows: .lnk, $Recycle.Bin, USBSTOR
        {
            "artifact_type": "lnk",
            "source_module": "lecmd",
            "timestamp_utc": "2024-01-10T10:00:00Z",
            "path": "C:\\Users\\Alice\\Desktop\\secret.lnk",
            "name": "secret.docx",
            "user": "Alice",
            "summary": "[LECmd] secret.docx",
            "raw": {"TargetName": "secret.docx"},
        },
        {
            "artifact_type": "recycle_bin",
            "source_module": "rbcmd",
            "timestamp_utc": "2024-01-10T10:05:00Z",
            "path": "C:\\$Recycle.Bin\\S-1-5-21\\$I123.txt",
            "name": "payload.exe",
            "user": "Alice",
            "summary": "[RBCmd] payload.exe",
            "raw": {"FileName": "payload.exe"},
        },
        {
            "artifact_type": "usb_device",
            "source_module": "recmd",
            "source_tag": "USBSTOR",
            "timestamp_utc": "2024-01-10T10:10:00Z",
            "path": "SYSTEM\\CurrentControlSet\\Enum\\USBSTOR",
            "name": "SanDisk Ultra",
            "user": "Alice",
            "summary": "[USBSTOR] SanDisk Ultra",
            "raw": {"DeviceName": "SanDisk Ultra"},
        },
        # macOS: Trash, RecentItems, Apple Mail, Wifi
        {
            "artifact_type": "mac_apt",
            "source_module": "mac_apt",
            "timestamp_utc": "2024-01-11T12:00:00Z",
            "path": "/Users/tracy/.Trash/.DS_Store",
            "name": "deleted_archive.zip",
            "user": "tracy",
            "summary": "[Trash] deleted_archive.zip",
            "raw": {"Original Name": "deleted_archive.zip", "User": "tracy"},
        },
        {
            "artifact_type": "mac_apt",
            "source_module": "mac_apt",
            "timestamp_utc": "2024-01-11T12:05:00Z",
            "path": "/Users/tracy/Library/Preferences/com.apple.recentitems.plist",
            "name": "budget.pdf",
            "user": "tracy",
            "summary": "[RecentItems] budget.pdf",
            "raw": {"Type": "DOCUMENT", "Name": "budget.pdf", "User": "tracy"},
        },
        {
            "artifact_type": "email_message",
            "source_module": "email_parser",
            "source_tag": "Apple Mail",
            "timestamp_utc": "2024-01-11T12:10:00Z",
            "path": "/Users/tracy/Library/Mail/V2/1.emlx",
            "name": "Hello",
            "user": "tracy@gmail.com",
            "summary": "[Apple Mail] Hello",
            "raw": {
                "from": "tracy@gmail.com",
                "to": "bob@example.com",
                "account": "tracy@gmail.com",
                "attachments": [{"filename": "invoice.pdf"}],
            },
        },
        {
            "artifact_type": "mac_apt",
            "source_module": "mac_apt",
            "timestamp_utc": "2024-01-11T12:15:00Z",
            "path": "/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist",
            "name": "CorpWiFi",
            "user": "tracy",
            "summary": "[Wifi] SSIDString: CorpWiFi",
            "raw": {"SSIDString": "CorpWiFi"},
        },
        # Linux: auth.log, .local/share/Trash, Firefox
        {
            "artifact_type": "auth_log",
            "source_module": "linux_artifacts",
            "source_tag": "auth.log",
            "timestamp_utc": "2024-01-12T08:00:00Z",
            "path": "/var/log/auth.log",
            "name": "auth.log",
            "user": "ubuntu",
            "summary": "Accepted publickey for ubuntu from 8.8.8.8 port 22",
            "raw": {},
        },
        {
            "artifact_type": "linux_trash",
            "source_module": "linux_artifacts",
            "source_tag": "linux_trash",
            "timestamp_utc": "2024-01-12T08:05:00Z",
            "path": "/home/ubuntu/.local/share/Trash/info/notes.txt.trashinfo",
            "name": "notes.txt",
            "user": "ubuntu",
            "summary": "Trash notes.txt",
            "raw": {},
        },
        {
            "artifact_type": "browser",
            "source_module": "firefox_native",
            "timestamp_utc": "2024-01-12T08:10:00Z",
            "path": "/home/ubuntu/.mozilla/firefox/places.sqlite",
            "name": "GitHub",
            "user": "ubuntu",
            "summary": "Firefox Visit: https://gist.github.com/user",
            "raw": {"url": "https://gist.github.com/user"},
        },
    ]
    insert_artifacts_batch(db_path, rows, add_to_timeline=False)

    graph = build_graph(db_path, max_nodes=120, exclude_system_accounts=True)
    labels = {n["label"] for n in graph["nodes"]}
    rels = {(e["relation_type"], e["weight"]) for e in graph["edges"]}

    # Windows
    assert "Alice" in labels
    assert "secret.docx" in labels
    assert "payload.exe" in labels
    assert "USB: SanDisk Ultra" in labels

    # macOS
    assert "tracy" in labels
    assert "tracy@gmail.com" in labels
    assert "bob@example.com" in labels
    assert "invoice.pdf" in labels
    assert "deleted_archive.zip" in labels
    assert "budget.pdf" in labels
    assert "Wi-Fi: CorpWiFi" in labels

    # Linux
    assert "ubuntu" in labels
    assert "IP: 8.8.8.8" in labels
    assert "notes.txt" in labels
    assert "github.com" in labels

    assert any(r[0] == "ELIMINÓ" for r in rels)
    assert any(r[0] == "ACCEDIÓ / RECIENTE" for r in rels)
    assert any(r[0] == "USA CORREO" for r in rels)
    assert any(r[0] == "CORREO A" for r in rels)
    assert any(r[0] == "ADJUNTO" for r in rels)
    assert any(r[0] == "VISITÓ" for r in rels)
    assert any(r[0] == "CONECTÓ A" for r in rels)

    tracy_node = next(n for n in graph["nodes"] if n["label"] == "tracy")
    details = get_node_details(db_path, tracy_node["id"])
    assert details is not None
    assert details["total_evidences"] >= 4
