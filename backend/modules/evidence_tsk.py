"""Módulo de acceso directo a evidencias forenses (.E01 multisegmento / .dd / .raw via pyewf + pytsk3 o carpetas)."""

from datetime import datetime, timezone
import importlib
import os
from pathlib import Path
from typing import Any

from backend.core.audit import utc_now_iso
from backend.core.database import get_case_db
from backend.core.taxonomy import classify_artifact
from backend.modules.base import ForensicPlugin, PluginRunResult, PluginStatus
from backend.modules.common import finish_module_run, insert_artifacts_batch, start_module_run

E01_EXTS = {".e01", ".ex01", ".s01", ".l01"}
RAW_IMAGE_EXTS = {".dd", ".raw", ".img", ".001", ".bin", ".dmg"}
IMAGE_EXTS = E01_EXTS | RAW_IMAGE_EXTS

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


def _detect_fs_label(pytsk3: Any, fs_info: Any) -> str:
    ftype = getattr(getattr(fs_info, "info", None), "ftype", None)
    if ftype is None:
        return "desconocido"

    mapping = [
        ("TSK_FS_TYPE_NTFS", "NTFS"),
        ("TSK_FS_TYPE_NTFS_DETECT", "NTFS"),
        ("TSK_FS_TYPE_EXT4", "ext4"),
        ("TSK_FS_TYPE_EXT3", "ext3"),
        ("TSK_FS_TYPE_EXT2", "ext2"),
        ("TSK_FS_TYPE_EXT_DETECT", "ext"),
        ("TSK_FS_TYPE_FAT32", "FAT32"),
        ("TSK_FS_TYPE_FAT16", "FAT16"),
        ("TSK_FS_TYPE_FAT12", "FAT12"),
        ("TSK_FS_TYPE_FAT_DETECT", "FAT"),
        ("TSK_FS_TYPE_EXFAT", "exFAT"),
        ("TSK_FS_TYPE_ISO9660", "ISO9660"),
        ("TSK_FS_TYPE_HFS", "HFS+"),
    ]
    for attr, label in mapping:
        val = getattr(pytsk3, attr, None)
        if val is not None and ftype == val:
            return label

    raw_str = str(ftype).upper()
    for token, label in (
        ("NTFS", "NTFS"),
        ("EXT4", "ext4"),
        ("EXT3", "ext3"),
        ("EXT2", "ext2"),
        ("FAT32", "FAT32"),
        ("FAT16", "FAT16"),
        ("EXFAT", "exFAT"),
        ("HFS", "HFS+"),
    ):
        if token in raw_str:
            return label
    return str(ftype)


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


def _import_forensic_libs(require_pyewf: bool) -> tuple[Any, Any]:
    missing: list[str] = []
    pytsk3_mod = None
    pyewf_mod = None

    try:
        pytsk3_mod = importlib.import_module("pytsk3")
    except ImportError:
        missing.append("pytsk3")

    if require_pyewf:
        try:
            pyewf_mod = importlib.import_module("pyewf")
        except ImportError:
            missing.append("pyewf")

    if missing:
        if len(missing) == 2:
            raise RuntimeError(
                "Faltan las librerías 'pytsk3' y 'pyewf' para analizar imágenes .E01 sin montarlas. "
                "Instala con: pip install pytsk3 pyewf-python (o libewf-python)."
            )
        if "pytsk3" in missing:
            raise RuntimeError(
                "Falta la librería 'pytsk3' para analizar imágenes forenses (.E01/.dd/.raw). "
                "Instala con: pip install pytsk3."
            )
        raise RuntimeError(
            "Falta la librería 'pyewf' para abrir imágenes EnCase (.E01). "
            "Instala con: pip install pyewf-python (o libewf-python)."
        )

    return pytsk3_mod, pyewf_mod


def _open_ewf_img_info(pytsk3: Any, pyewf: Any, evidence_path: Path) -> tuple[Any, Any]:
    try:
        filenames = pyewf.glob(str(evidence_path))
        ewf_handle = pyewf.handle()
        ewf_handle.open(filenames)
    except OSError as exc:
        msg = str(exc).lower()
        if "missing segment" in msg or "segment file" in msg or "unable to open" in msg:
            raise RuntimeError(
                "Imagen E01 incompleta: faltan archivos de segmento (.E02, .E03...) en la carpeta de origen"
            ) from exc
        raise RuntimeError(f"Error al abrir la imagen E01 con pyewf: {exc}") from exc

    base_cls = getattr(pytsk3, "Img_Info", object)

    class _EWFImgInfo(base_cls):  # type: ignore[valid-type, misc]
        def __init__(self, handle: Any) -> None:
            self._ewf_handle = handle
            try:
                super().__init__(url="", type=getattr(pytsk3, "TSK_IMG_TYPE_EXTERNAL", 0))
            except TypeError:
                try:
                    super().__init__()
                except Exception:
                    pass

        def close(self) -> None:
            self._ewf_handle.close()

        def read(self, offset: int, size: int) -> bytes:
            self._ewf_handle.seek(offset)
            return self._ewf_handle.read(size)

        def get_size(self) -> int:
            return int(self._ewf_handle.get_media_size())

    return _EWFImgInfo(ewf_handle), ewf_handle


def _open_filesystems(pytsk3: Any, img_info: Any) -> list[tuple[int, Any]]:
    """Abre particiones válidas con Volume_Info y hace fallback automático a FS_Info(offset=0)."""
    fs_handles: list[tuple[int, Any]] = []
    try:
        volume = pytsk3.Volume_Info(img_info)
        block_size = int(getattr(getattr(volume, "info", None), "block_size", 512) or 512)
        alloc_flag = getattr(pytsk3, "TSK_VS_PART_FLAG_ALLOC", 1)
        for part in volume:
            if int(getattr(part, "len", 0) or 0) <= 0:
                continue
            flags = getattr(part, "flags", alloc_flag)
            if flags & alloc_flag:
                offset_bytes = int(part.start) * block_size
                try:
                    fs_handles.append((offset_bytes, pytsk3.FS_Info(img_info, offset=offset_bytes)))
                except Exception:
                    continue
    except Exception:
        pass

    if not fs_handles:
        fs_handles.append((0, pytsk3.FS_Info(img_info, offset=0)))

    return fs_handles


class EvidenceTSKPlugin(ForensicPlugin):
    module_id = "tsk_evidence"
    name = "Explorador Directo de Imágenes (.E01 / .dd / TSK)"
    category = "filesystem"
    description = "Acceso no destructivo directo a imágenes .E01/.dd/.raw (pyewf + pytsk3) o carpetas montadas."
    executable_name = "python"
    download_url = "https://github.com/py4n6/pytsk"
    report_category = "Sistema de Archivos"
    report_priority = 3
    is_raw_filesystem = True
    supported_host_os = ["windows", "linux"]
    supported_target_os = ["any"]
    install_hint_windows = "pip install pytsk3 pyewf-python"
    install_hint_linux = "pip install pytsk3 libewf-python"

    def check_availability(self, custom_path: str | None = None) -> PluginStatus:
        missing: list[str] = []
        for mod_name in ("pytsk3", "pyewf"):
            try:
                importlib.import_module(mod_name)
            except ImportError:
                missing.append(mod_name)

        ver = (
            "pytsk3 + pyewf activos (.E01/.dd/.raw sin montaje externo)"
            if not missing
            else f"Faltan librerías para imágenes: {', '.join(missing)} (solo modo carpeta disponible)"
        )
        return PluginStatus(
            module_id=self.module_id,
            name=self.name,
            category=self.category,
            description=self.description,
            executable_name="pytsk3+pyewf",
            download_url=self.download_url,
            is_available=True,
            resolved_path="pytsk3",
            version=ver,
            supported_host_os=self.supported_host_os,
            supported_target_os=self.supported_target_os,
            install_hint_windows=self.install_hint_windows,
            install_hint_linux=self.install_hint_linux,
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

        ewf_handle = None
        img_info = None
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
                ext = evidence_path.suffix.lower()
                is_e01 = ext in E01_EXTS
                pytsk3, pyewf = _import_forensic_libs(require_pyewf=is_e01)

                if is_e01:
                    img_info, ewf_handle = _open_ewf_img_info(pytsk3, pyewf, evidence_path)
                else:
                    img_info = pytsk3.Img_Info(str(evidence_path))

                fs_handles = _open_filesystems(pytsk3, img_info)
                reg_type = getattr(pytsk3, "TSK_FS_META_TYPE_REG", 1)
                dir_type = getattr(pytsk3, "TSK_FS_META_TYPE_DIR", 2)

                for offset_bytes, fs_info in fs_handles:
                    fs_label = _detect_fs_label(pytsk3, fs_info)
                    fs_types.add(fs_label)

                    stack: list[str] = ["/"]
                    visited_dirs: set[str] = set()
                    while stack and len(rows) < max_files:
                        cur_dir = stack.pop()
                        if cur_dir in visited_dirs:
                            continue
                        visited_dirs.add(cur_dir)

                        cur_low = cur_dir.lower()
                        if any(noise.rstrip("/") == cur_low.rstrip("/") or noise in f"{cur_low}/" for noise in EXCLUDED_OS_NOISE_DIRS):
                            continue

                        try:
                            directory = fs_info.open_dir(path=cur_dir)
                        except Exception:
                            continue

                        for entry in directory:
                            if len(rows) >= max_files:
                                break
                            try:
                                raw_name = getattr(getattr(entry, "info", None), "name", None)
                                name_bytes = getattr(raw_name, "name", b"")
                                name_str = (
                                    name_bytes.decode("utf-8", errors="replace")
                                    if isinstance(name_bytes, (bytes, bytearray))
                                    else str(name_bytes)
                                )
                                if not name_str or name_str in (".", "..", "$OrphanFiles"):
                                    continue

                                meta = getattr(entry.info, "meta", None)
                                if meta is None:
                                    continue

                                full_path = f"{cur_dir.rstrip('/')}/{name_str}" if cur_dir != "/" else f"/{name_str}"
                                m_type = getattr(meta, "type", None)

                                if m_type == dir_type:
                                    stack.append(full_path)
                                elif m_type == reg_type:
                                    size_b = int(getattr(meta, "size", 0) or 0)
                                    mtime_raw = getattr(meta, "mtime", None)
                                    ts_iso = _ts_to_iso(mtime_raw)
                                    add_row(full_path, name_str, ts_iso, size_b, {"fs_type": fs_label, "offset": offset_bytes})

                                    if extracted_count < MAX_EXTRACT_FILES and _is_relevant_forensic_file(full_path, name_str, size_b):
                                        try:
                                            rel = full_path.lstrip("/\\").replace(":", "")
                                            dest = extract_dir / rel
                                            dest.parent.mkdir(parents=True, exist_ok=True)
                                            pos = 0
                                            chunk_size = 1024 * 1024
                                            with dest.open("wb") as out_f:
                                                while pos < size_b:
                                                    data = entry.read_random(pos, min(chunk_size, size_b - pos))
                                                    if not data:
                                                        break
                                                    out_f.write(data)
                                                    pos += len(data)
                                            if mtime_raw and float(mtime_raw) > 0:
                                                mt = float(mtime_raw)
                                                os.utime(dest, (mt, mt))
                                            extracted_count += 1
                                        except Exception:
                                            continue
                            except Exception:
                                continue
            else:
                raise FileNotFoundError(f"Ruta de evidencia no encontrada: {evidence_path}")

            detected_os = "macos" if (os_flags["macos"] or "HFS+" in fs_types or "APFS" in fs_types) else ("linux" if os_flags["linux"] and not os_flags["windows"] else ("windows" if os_flags["windows"] else "unknown"))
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
        finally:
            try:
                if img_info is not None and hasattr(img_info, "close"):
                    img_info.close()
            except Exception:
                pass
            try:
                if ewf_handle is not None and hasattr(ewf_handle, "close"):
                    ewf_handle.close()
            except Exception:
                pass
