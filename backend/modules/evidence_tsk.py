"""Módulo de acceso directo a evidencias forenses (.E01/.dd/.raw/.img/.vmdk/.vhdx) vía Dissect + TSK CLI."""

from datetime import datetime, timezone
import os
from pathlib import Path
from typing import Any

from backend.core.audit import utc_now_iso
from backend.core.database import get_case_db
from backend.core.forensic_image import (
    E01_EXTS,
    IMAGE_EXTS,
    RAW_IMAGE_EXTS,
    VM_IMAGE_EXTS,
    ForensicImageSession,
    find_tsk_binary,
    is_dissect_available,
)
from backend.core.taxonomy import classify_artifact
from backend.modules.base import ForensicPlugin, PluginRunResult, PluginStatus
from backend.modules.common import finish_module_run, insert_artifacts_batch, start_module_run

MAX_EXTRACT_FILE_BYTES = 50 * 1024 * 1024  # 50 MB por artefacto relevante
MAX_EXTRACT_FILES = 3000

EXCLUDED_OS_NOISE_DIRS = (
    "/usr/share/man/",
    "/usr/share/doc/",
    "/usr/lib/",
    "/usr/include/",
    "/lib/",
    "/lib64/",
    "/proc/",
    "/sys/",
    "/var/cache/",
    "/var/lib/dpkg/",
    "/var/lib/apt/",
    "/var/lib/rpm/",
)

RELEVANT_EXACT_NAMES = {
    "os-release",
    "lsb-release",
    "redhat-release",
    "hostname",
    "timezone",
    "hosts",
    "passwd",
    "shadow",
    "group",
    "gshadow",
    "sudoers",
    "crontab",
    "rc.local",
    "auth.log",
    "secure",
    "syslog",
    "messages",
    "kern.log",
    "dpkg.log",
    "history.log",
    "yum.log",
    "dnf.log",
    "btmp",
    "wtmp",
    "lastlog",
    ".bash_history",
    ".zsh_history",
    ".sh_history",
    "authorized_keys",
    "known_hosts",
    "config",
    "id_rsa",
    "id_ed25519",
    "places.sqlite",
    "cookies.sqlite",
    "formhistory.sqlite",
    "history",
    "web data",
    "login data",
    "ntuser.dat",
    "usrclass.dat",
    "system",
    "software",
    "sam",
    "security",
    "amcache.hve",
    "activitiescache.db",
    "srudb.dat",
    "$mft",
    "$usnjrnl",
}

RELEVANT_SUFFIXES = (
    ".evtx",
    ".pf",
    ".lnk",
    ".automaticdestinations-ms",
    ".customdestinations-ms",
    ".trashinfo",
    ".eml",
    ".emlx",
    ".mbox",
    ".mbx",
    ".msf",
    ".msg",
    ".pst",
    ".ost",
    ".log",
    ".conf",
    ".service",
    ".timer",
    ".desktop",
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".odt",
    ".pptx",
    ".txt",
    ".csv",
    ".json",
    ".xml",
)


def _ts_to_iso(ts: int | float | None) -> str | None:
    if not ts:
        return None
    try:
        val = float(ts)
        if val <= 0:
            return None
        return datetime.fromtimestamp(val, tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return None


def _is_relevant_forensic_file(path_str: str, name_str: str, size_bytes: int) -> bool:
    if size_bytes <= 0 or size_bytes > MAX_EXTRACT_FILE_BYTES:
        return False
    low = path_str.lower().replace("\\", "/")
    if any(noise in low for noise in EXCLUDED_OS_NOISE_DIRS):
        return False

    name_low = name_str.lower()
    if name_low in RELEVANT_EXACT_NAMES or name_low.endswith((".pst", ".ost", ".msg", ".eml", ".emlx", ".mbox", ".mbx", ".msf")):
        return True
    if any(
        marker in low
        for marker in (
            "/etc/cron",
            "/etc/sudoers",
            "/etc/systemd/system/",
            "/etc/init.d/",
            "/var/spool/cron/",
            "/var/log/auth.log",
            "/var/log/secure",
            "/var/log/syslog",
            "/var/log/messages",
            "/var/log/kern.log",
            "/var/log/dpkg.log",
            "/var/log/apt/history.log",
            "/var/log/yum.log",
            "/var/log/dnf.log",
            "/private/var/log/",
            "/private/etc/",
            "/.ssh/",
            "/.config/autostart/",
            "/.local/share/trash/info/",
            "/.mozilla/firefox/",
            "/snap/firefox/",
            "/.thunderbird/",
            "/library/thunderbird/",
            "/appdata/roaming/thunderbird/",
            "/library/mail/",
            "/appdata/local/microsoft/outlook/",
            "/outlook files/",
            "microsoft.windowscommunicationsapps",
            "/imapmail/",
            "/local folders/",
            "$recycle.bin",
            "system32/config/",
            "winevt/logs/",
            "windows/prefetch/",
        )
    ):
        return True
    if ("/home/" in low or "/root/" in low or "/users/" in low or "/desktop/" in low or "/documents/" in low or "/downloads/" in low) and name_low.endswith(RELEVANT_SUFFIXES):
        return True
    return False


class EvidenceTSKPlugin(ForensicPlugin):
    module_id = "tsk_evidence"
    name = "Explorador Directo de Imágenes (.E01 / .dd / Dissect + TSK)"
    category = "filesystem"
    description = "Acceso no destructivo a imágenes .E01/.dd/.raw/.img/.vmdk/.vhdx mediante motor dual Dissect + The Sleuth Kit."
    executable_name = "fls.exe"
    download_url = ""
    github_repo = "sleuthkit/sleuthkit"
    install_method = "github"
    asset_pattern = r"sleuthkit-.*-win32\.zip$"
    asset_patterns = {
        "windows": r"sleuthkit-.*-win32\.zip$",
        "linux": r"sleuthkit-.*\.tar\.gz$",
        "macos": r"sleuthkit-.*\.tar\.gz$",
        "any": r"sleuthkit-.*-win32\.zip$",
    }
    report_category = "Sistema de Archivos"
    report_priority = 3
    is_raw_filesystem = True
    supported_host_os = ["windows", "linux", "macos"]
    supported_target_os = ["any"]
    install_hint_windows = "Motor Dissect incluido; opcionalmente instala binarios Sleuth Kit desde Configuración → Módulos Forenses."
    install_hint_linux = "Motor Dissect incluido; opcionalmente instala sleuthkit con apt/dnf."
    version_args = ["-V"]

    def check_availability(self, custom_path: str | None = None) -> PluginStatus:
        dissect_ok = is_dissect_available()
        fls_bin = find_tsk_binary("fls")
        parts: list[str] = []
        if dissect_ok:
            parts.append("Dissect (E01/RAW/VMDK/VHDX + NTFS/FAT/EXT4/APFS)")
        if fls_bin:
            parts.append(f"TSK CLI ({fls_bin.name})")
        ver = " + ".join(parts) if parts else "Modo carpeta (instala Sleuth Kit o Dissect)"
        return self._build_status(
            is_available=dissect_ok or bool(fls_bin),
            resolved_path=str(fls_bin) if fls_bin else ("dissect" if dissect_ok else ""),
            version=ver,
            executable_name=fls_bin.name if fls_bin else "dissect",
        )

    def run(
        self,
        case_db_path: Path,
        evidence_path: Path,
        output_dir: Path,
        actor: str = "system",
        **kwargs: Any,
    ) -> PluginRunResult:
        evidence_id = kwargs.get("evidence_id")
        max_files = int(kwargs.get("max_files", 50000))
        extract_dir = Path(
            kwargs.get("extract_dir")
            or (case_db_path.parent / "extracted" / (evidence_id or evidence_path.stem))
        )
        run_id = start_module_run(case_db_path, self.module_id, evidence_id, f"scan {evidence_path}")

        rows: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, str | None]] = set()
        fs_types: set[str] = set()
        extracted_count = 0
        os_flags = {"windows": False, "linux": False, "macos": False}

        with get_case_db(case_db_path) as conn:
            conn.execute(
                "DELETE FROM timeline_events WHERE source = ? AND COALESCE(evidence_id, '') = ?",
                (self.module_id, evidence_id or ""),
            )
            conn.execute(
                "DELETE FROM artifacts WHERE source_module = ? AND COALESCE(evidence_id, '') = ?",
                (self.module_id, evidence_id or ""),
            )

        def add_row(path_str: str, name_str: str, ts_iso: str | None, size_bytes: int, raw_extra: dict[str, Any]) -> None:
            key = (path_str, ts_iso)
            if key in seen_keys:
                return
            seen_keys.add(key)
            low = path_str.lower().replace("\\", "/")
            if "windows/system32" in low or "ntuser.dat" in low or "/users/" in low:
                os_flags["windows"] = True
            if "/system/library/coreservices/systemversion.plist" in low or "/library/preferences/" in low or "/library/safari/" in low or ".ds_store" in low or "about stacks.pdf" in low:
                os_flags["macos"] = True
            if "/etc/passwd" in low or "/var/log/" in low or ".bash_history" in low or ".trashinfo" in low:
                os_flags["linux"] = True

            rows.append(
                {
                    "artifact_type": "recycle_bin" if "$RECYCLE.BIN" in path_str.upper() else "filesystem_entry",
                    "source_module": self.module_id,
                    "timestamp_utc": ts_iso,
                    "path": path_str,
                    "name": name_str,
                    "summary": f"{path_str} ({size_bytes} bytes)",
                    "raw": {"size_bytes": size_bytes, **raw_extra},
                }
            )

        try:
            if evidence_path.is_dir():
                fs_types.add("directory")
                for idx, item in enumerate(evidence_path.rglob("*")):
                    if idx >= max_files:
                        break
                    try:
                        if item.is_file():
                            st = item.stat()
                            ts_iso = _ts_to_iso(st.st_mtime)
                            add_row(str(item), item.name, ts_iso, st.st_size, {"mtime_utc": ts_iso, "ctime_utc": _ts_to_iso(st.st_ctime)})
                    except Exception:
                        continue
            elif evidence_path.is_file():
                with ForensicImageSession(evidence_path) as session:
                    fs_types.update(session.fs_labels)
                    for full_path, name_str, size_b, ts_iso, mtime_raw, fs_label, offset_bytes, read_fn in session.iter_files_recursive(
                        max_files=max_files,
                        excluded_dirs=EXCLUDED_OS_NOISE_DIRS,
                    ):
                        add_row(
                            full_path,
                            name_str,
                            ts_iso,
                            size_b,
                            {"fs_type": fs_label, "offset": offset_bytes, "engine": session.engine_name},
                        )
                        if extracted_count < MAX_EXTRACT_FILES and _is_relevant_forensic_file(full_path, name_str, size_b):
                            try:
                                rel = full_path.lstrip("/\\").replace(":", "")
                                dest = extract_dir / rel
                                dest.parent.mkdir(parents=True, exist_ok=True)
                                data = read_fn()
                                dest.write_bytes(data)
                                if mtime_raw and float(mtime_raw) > 0:
                                    mt = float(mtime_raw)
                                    os.utime(dest, (mt, mt))
                                extracted_count += 1
                            except Exception:
                                continue
            else:
                raise FileNotFoundError(f"Ruta de evidencia no encontrada: {evidence_path}")

            detected_os = (
                "macos"
                if (os_flags["macos"] or "HFS+" in fs_types or "APFS" in fs_types)
                else ("linux" if os_flags["linux"] and not os_flags["windows"] else ("windows" if os_flags["windows"] else "unknown"))
            )
            if detected_os != "unknown":
                now_utc = utc_now_iso()
                with get_case_db(case_db_path) as conn:
                    conn.execute(
                        "INSERT OR REPLACE INTO case_metadata (key, value, updated_at_utc) VALUES ('target_os', ?, ?)",
                        (detected_os, now_utc),
                    )
                    conn.execute(
                        "INSERT OR REPLACE INTO case_metadata (key, value, updated_at_utc) VALUES ('os_label', ?, ?)",
                        ("macOS" if detected_os == "macos" else ("Linux / Ubuntu" if detected_os == "linux" else "Windows"), now_utc),
                    )

            for r in rows:
                r.setdefault("raw", {})
                r["raw"]["report_category"] = classify_artifact(
                    self.module_id,
                    r.get("artifact_type", ""),
                    target_os=detected_os,
                    raw_source=f"{r.get('path', '')} {r.get('summary', '')}",
                )
            count = insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id)
            fs_desc = ", ".join(sorted(fs_types)) or "desconocido"
            details_msg = (
                f"scan {evidence_path} | FS: {fs_desc} | SO: {detected_os} | "
                f"archivos={count} | extraidos={extracted_count} -> {extract_dir}"
            )
            finish_module_run(case_db_path, run_id, self.module_id, "completed", count, details_msg, actor=actor)
            return PluginRunResult(module_id=self.module_id, success=True, records_ingested=count)
        except Exception as exc:
            finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, error_message=str(exc), actor=actor)
            return PluginRunResult(module_id=self.module_id, success=False, error_message=str(exc))
