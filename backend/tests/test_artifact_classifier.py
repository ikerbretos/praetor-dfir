import pytest
from backend.core.artifact_classifier import classify_artifact, normalize_logical_path


@pytest.mark.parametrize(
    "module_id,artifact_type,target_os,raw_source,logical_path,expected",
    [
        # Windows
        ("MFTECmd", "", "windows", "$MFT entry 42", "C:\\$MFT", ("Sistema de Archivos y Eventos", "MFT (Master File Table)")),
        ("RBCmd", "", "windows", "$I12345.txt", "C:\\$Recycle.Bin\\S-1-5-21\\$I12345.txt", ("Archivos Eliminados", "Papelera ($Recycle.Bin)")),
        ("PECmd", "", "windows", "CHROME.EXE-1234.pf", "C:\\Windows\\Prefetch\\CHROME.EXE-1234.pf", ("Ejecución, Comandos y Persistencia", "Prefetch")),
        ("LECmd", "", "windows", "report.lnk", "C:\\Users\\Alice\\Desktop\\report.lnk", ("Documentos y Actividad de Usuario", "Accesos Directos (.lnk)")),
        ("EvtxECmd", "", "windows", "Security.evtx Event 4624", "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx", ("Logs, Red y Seguridad", "Event Logs (.evtx)")),
        ("RECmd", "", "windows", "USBSTOR\\Disk&Ven_SanDisk", "SYSTEM\\CurrentControlSet\\Enum\\USBSTOR", ("Dispositivos USB y Almacenamiento", "Dispositivos USB y Volúmenes")),
        # macOS (with collision keywords in body)
        ("mac_apt", "", "macos", "[FsEvents] /Users/tracy/Library/Safari/History.db", "", ("Sistema de Archivos y Eventos", "FSEvents")),
        ("mac_apt", "", "macos", "[RecentItems] Volume Name: Macintosh HD", "", ("Documentos y Actividad de Usuario", "Elementos Recientes (Recent Items)")),
        ("mac_apt", "", "macos", "[Users] _usbmuxd (UID 213)", "", ("Información del Sistema y Cuentas", "Cuentas de Usuario")),
        ("mac_apt", "", "macos", "[Dock Items] /Applications/Firefox.app", "", ("Documentos y Actividad de Usuario", "Dock / Accesos Rápidos")),
        # Linux
        ("dissect", "", "linux", "sshd[101]: Accepted publickey", "/var/log/auth.log", ("Logs, Red y Seguridad", "Logs de Autenticación y Accesos")),
        ("dissect", "", "linux", "sudo apt update", "/home/ubuntu/.bash_history", ("Ejecución, Comandos y Persistencia", "Historial de Shell (Bash / Zsh)")),
        ("dissect", "", "linux", "0 * * * * /usr/local/bin/backup.sh", "/etc/crontab", ("Ejecución, Comandos y Persistencia", "Persistencia (Cron / Systemd)")),
        ("dissect", "", "linux", "deleted_note.txt", "/home/ubuntu/.local/share/Trash/files/deleted_note.txt", ("Archivos Eliminados", "Papelera (Linux Trash)")),
        ("dissect", "", "linux", "root:x:0:0:root:/root:/bin/bash", "/etc/passwd", ("Información del Sistema y Cuentas", "Cuentas y Permisos Linux")),
    ],
)
def test_classify_artifact_multiplatform(module_id, artifact_type, target_os, raw_source, logical_path, expected):
    assert classify_artifact(module_id, artifact_type, target_os, raw_source, logical_path) == expected


def test_normalize_logical_path():
    assert normalize_logical_path(
        "C:\\Forensics\\cases\\case_tmp\\extracted\\ev_1\\Users\\tracy\\Library\\Mail\\V2",
        target_os="macos",
    ) == "/Users/tracy/Library/Mail/V2"
    assert normalize_logical_path(
        "/cases/case_1/extracted/ev_2/Users/Alice/Desktop/doc.lnk",
        target_os="windows",
    ) == "\\Users\\Alice\\Desktop\\doc.lnk"
