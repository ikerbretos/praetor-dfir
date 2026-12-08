from pathlib import Path
import plistlib
import pytest

from backend.core.artifact_registry import ArtifactSpec, artifact_registry
from backend.core.os_profiler import OSProfiler


def test_os_profiler_windows(tmp_path: Path):
    (tmp_path / "Windows" / "System32" / "config").mkdir(parents=True)
    (tmp_path / "Windows" / "System32" / "config" / "SOFTWARE").write_bytes(b"regf")
    (tmp_path / "Windows" / "System32" / "config" / "SAM").write_bytes(b"regf")
    (tmp_path / "$MFT").write_bytes(b"FILE")
    (tmp_path / "Users" / "Alice").mkdir(parents=True)
    (tmp_path / "Users" / "Public").mkdir(parents=True)

    prof = OSProfiler.profile_directory(tmp_path)
    assert prof.os_family == "windows"
    assert "Alice" in prof.users
    assert "Public" not in prof.users
    assert "pecmd" in prof.recommended_modules
    assert "email_parser" in prof.recommended_modules


def test_os_profiler_macos(tmp_path: Path):
    core_services = tmp_path / "System" / "Library" / "CoreServices"
    core_services.mkdir(parents=True)
    plist_data = plistlib.dumps(
        {
            "ProductName": "Mac OS X",
            "ProductUserVisibleVersion": "10.6.8",
            "ProductBuildVersion": "10K549",
        }
    )
    (core_services / "SystemVersion.plist").write_bytes(plist_data)
    for u in ("tracysumtwelve", "terrysumtwelve", "joesumtwelve (Deleted)", "Guest"):
        (tmp_path / "Users" / u / "Library").mkdir(parents=True)
    (tmp_path / "private" / "var" / "root").mkdir(parents=True)

    prof = OSProfiler.profile_directory(tmp_path)
    assert prof.os_family == "macos"
    assert "10.6.8" in prof.os_label
    assert "tracysumtwelve" in prof.users
    assert "joesumtwelve (Deleted)" in prof.users
    assert "root" in prof.users
    assert "mac_apt" in prof.recommended_modules
    assert "email_parser" in prof.recommended_modules


def test_os_profiler_linux(tmp_path: Path):
    (tmp_path / "etc").mkdir(parents=True)
    (tmp_path / "etc" / "os-release").write_text('PRETTY_NAME="Ubuntu 22.04.4 LTS"\nVERSION_ID="22.04"\n', encoding="utf-8")
    (tmp_path / "etc" / "hostname").write_text("dfir-ubuntu\n", encoding="utf-8")
    (tmp_path / "etc" / "passwd").write_text(
        "root:x:0:0:root:/root:/bin/bash\n"
        "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
        encoding="utf-8",
    )
    (tmp_path / "home" / "ubuntu").mkdir(parents=True)

    prof = OSProfiler.profile_directory(tmp_path)
    assert prof.os_family == "linux"
    assert prof.os_label == "Ubuntu 22.04.4 LTS"
    assert prof.hostname == "dfir-ubuntu"
    assert "root" in prof.users
    assert "ubuntu" in prof.users
    assert "www-data" not in prof.users
    assert "linux_artifacts" in prof.recommended_modules


@pytest.mark.parametrize(
    "source_module,source_tag,os_family,expected_id,expected_cat,expected_type",
    [
        ("mac_apt", "FsEvents", "macos", "macos_fsevents", "Sistema de Archivos y Eventos", "FSEvents"),
        ("mac_apt", "Spotlight-DataVolume0", "macos", "macos_spotlight", "Sistema de Archivos y Eventos", "Spotlight"),
        ("mac_apt", "RecentItems", "macos", "macos_recent_items", "Documentos y Actividad de Usuario", "Elementos Recientes (Recent Items)"),
        ("mac_apt", "Quarantine", "macos", "macos_quarantine", "Navegación Web y Descargas", "Descargas y Cuarentena (Quarantine)"),
        ("email_parser", "Apple Mail", "macos", "cross_apple_mail", "Correo y Comunicaciones", "Apple Mail"),
        ("pecmd", "PECmd", "windows", "win_prefetch", "Ejecución, Comandos y Persistencia", "Prefetch"),
        ("evtxecmd", "EvtxECmd", "windows", "win_evtx", "Logs, Red y Seguridad", "Event Logs (.evtx)"),
        ("linux_artifacts", "auth.log", "linux", "linux_auth_logs", "Logs, Red y Seguridad", "Logs de Autenticación y Accesos"),
        ("linux_artifacts", "bash_history", "linux", "linux_shell_history", "Ejecución, Comandos y Persistencia", "Historial de Shell (Bash / Zsh)"),
    ],
)
def test_artifact_registry_resolve(source_module, source_tag, os_family, expected_id, expected_cat, expected_type):
    spec = artifact_registry.resolve(source_module=source_module, source_tag=source_tag, os_family=os_family)
    assert isinstance(spec, ArtifactSpec)
    assert spec.artifact_id == expected_id
    assert spec.category == expected_cat
    assert spec.artifact_type == expected_type


@pytest.mark.parametrize(
    "header,os_family,expected_id",
    [
        (b"!BDN\x00\x01\x02\x03", "windows", "cross_outlook_mail"),
        (b"ElfFile\x00\x01\x00", "windows", "win_evtx"),
        (b"SCCA\x11\x00\x00\x00", "windows", "win_prefetch"),
        (b"MAM\x04\x00\x00\x00\x00", "windows", "win_prefetch"),
        (b"SQLite format 3\x00", "macos", "cross_chromium"),
        (b"From user@example.com Mon Jan 1 00:00:00 2024\n", "linux", "cross_thunderbird"),
    ],
)
def test_magic_bytes_detection(header, os_family, expected_id):
    spec = artifact_registry.match_magic_bytes(header, os_family=os_family)
    assert spec is not None
    assert spec.artifact_id == expected_id
