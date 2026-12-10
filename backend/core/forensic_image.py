"""Motor forense dual 100% autocontenido (Dissect embebido + binarios oficiales The Sleuth Kit).

Cero dependencia de pytsk3/pyewf compilados. Soporta .E01, .dd, .raw, .img, .vmdk, .vhdx.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import logging
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import threading
from typing import Any, Callable, Iterator

from backend.core.config import BASE_DIR, REPO_ROOT, settings

logger = logging.getLogger(__name__)

E01_EXTS = {".e01", ".ex01", ".s01", ".l01"}
RAW_IMAGE_EXTS = {".dd", ".raw", ".img", ".001", ".bin", ".dmg"}
VM_IMAGE_EXTS = {".vmdk", ".vhdx"}
IMAGE_EXTS = E01_EXTS | RAW_IMAGE_EXTS | VM_IMAGE_EXTS


def hidden_subprocess_kwargs() -> dict[str, Any]:
    """Oculta ventanas de consola en Windows y cierra stdin en subprocesos."""
    kw: dict[str, Any] = {"stdin": subprocess.DEVNULL}
    if sys.platform == "win32":
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    return kw


def find_tsk_binary(exe_name: str) -> Path | None:
    """Localiza ejecutables de The Sleuth Kit (mmls, fls, icat, istat, tsk_recover)."""
    candidates = [exe_name]
    if sys.platform == "win32" and not exe_name.lower().endswith(".exe"):
        candidates.insert(0, f"{exe_name}.exe")

    search_roots = [
        settings.tools_dir / "tsk_evidence",
        settings.tools_dir / "sleuthkit",
        REPO_ROOT / "tools" / "tsk_evidence",
        REPO_ROOT / "tools" / "sleuthkit",
        REPO_ROOT / "sleuthkit",
        BASE_DIR.parent / "sleuthkit",
        BASE_DIR / "sleuthkit",
    ]
    for root in search_roots:
        if not root.is_dir():
            continue
        for cand in candidates:
            direct = root / cand
            if direct.is_file():
                return direct
            bin_sub = root / "bin" / cand
            if bin_sub.is_file():
                return bin_sub
            for found in root.rglob(cand):
                if found.is_file():
                    return found

    for cand in candidates:
        which = shutil.which(cand)
        if which:
            return Path(which)
    return None


def is_dissect_available() -> bool:
    """Comprueba si dissect.target, dissect.evidence, dissect.volume y dissect.ntfs son importables."""
    try:
        import dissect.evidence  # noqa: F401
        import dissect.ntfs  # noqa: F401
        import dissect.target  # noqa: F401
        import dissect.volume  # noqa: F401
        return True
    except ImportError:
        return False


def _ts_to_iso(val: Any) -> str:
    if not val:
        return ""
    if isinstance(val, datetime):
        dt = val if val.tzinfo else val.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    try:
        num = float(val)
        if num <= 0:
            return ""
        return datetime.fromtimestamp(num, tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError, TypeError):
        return ""


def _ts_to_epoch(val: Any) -> float | None:
    if not val:
        return None
    if isinstance(val, datetime):
        dt = val if val.tzinfo else val.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    try:
        num = float(val)
        return num if num > 0 else None
    except (ValueError, TypeError):
        return None


def _fs_label_from_obj(fs_obj: Any) -> str:
    cls_name = type(fs_obj).__name__.lower()
    if "ntfs" in cls_name:
        return "NTFS"
    if "exfat" in cls_name:
        return "exFAT"
    if "fat" in cls_name:
        return "FAT"
    if "ext" in cls_name:
        return "ext4"
    if "apfs" in cls_name:
        return "APFS"
    if "xfs" in cls_name:
        return "XFS"
    if "btrfs" in cls_name:
        return "Btrfs"
    return type(fs_obj).__name__.replace("Filesystem", "") or "desconocido"


@dataclass
class ForensicVolumeEntry:
    name: str
    path: str
    is_dir: bool
    size: int
    modified_utc: str
    accessed_utc: str
    created_utc: str
    inode: str = ""
    fs_label: str = ""


_BITLOCKER_KEY_CACHE: dict[tuple[str, str, int], str] = {}
_BITLOCKER_LOCK = threading.Lock()


def set_bitlocker_key(case_id: str, evidence_id: str, partition_index: int, recovery_key: str) -> None:
    """Almacena temporalmente la clave BitLocker solo en RAM (nunca en SQLite ni disco)."""
    with _BITLOCKER_LOCK:
        _BITLOCKER_KEY_CACHE[(case_id, evidence_id, int(partition_index))] = recovery_key.strip()


def get_bitlocker_keys_for_evidence(case_id: str, evidence_id: str) -> dict[int, str]:
    with _BITLOCKER_LOCK:
        return {
            p_idx: key
            for (cid, eid, p_idx), key in _BITLOCKER_KEY_CACHE.items()
            if cid == case_id and eid == evidence_id
        }


def _is_bitlocker_stream(stream: Any) -> bool:
    try:
        pos = stream.tell()
    except Exception:
        pos = 0
    try:
        stream.seek(0)
        head = stream.read(64) or b""
        if b"-FVE-FS-" in head:
            return True
    except Exception:
        pass
    finally:
        try:
            stream.seek(pos)
        except Exception:
            pass
    try:
        from dissect.fve import bde  # type: ignore

        return bool(bde.is_bde_volume(stream))
    except Exception:
        return False


def _unlock_bde_stream(stream: Any, key: str) -> Any:
    from dissect.fve import bde  # type: ignore

    stream.seek(0)
    b = bde.BDE(stream)
    clean = key.strip()
    digits_only = re.sub(r"[-\s]", "", clean)
    if len(digits_only) == 48 and digits_only.isdigit():
        b.unlock_with_recovery_password(clean)
    else:
        b.unlock_with_passphrase(clean)
    if not getattr(b, "unlocked", False):
        raise ValueError("Clave de recuperación o contraseña BitLocker incorrecta")
    return b.open()


def _iter_raw_partitions(raw_stream: Any) -> list[tuple[int, int, int, Any]]:
    """Devuelve [(partition_index, offset, size, stream), ...]."""
    from dissect.volume import disk as dv_disk

    out: list[tuple[int, int, int, Any]] = []
    try:
        raw_stream.seek(0)
        disk = dv_disk.Disk.open(raw_stream)
        for idx, part in enumerate(getattr(disk, "partitions", []) or []):
            sz = int(getattr(part, "size", 0) or 0)
            if sz <= 0:
                continue
            try:
                p_stream = part.open()
                out.append((idx, int(getattr(part, "offset", 0) or 0), sz, p_stream))
            except Exception:
                continue
    except Exception:
        pass

    if not out:
        try:
            raw_stream.seek(0, 2)
            sz = int(raw_stream.tell())
            raw_stream.seek(0)
        except Exception:
            sz = 0
        out.append((0, 0, sz, raw_stream))
    return out


def _open_container_stream(cont: Any) -> Any:
    return cont.open() if hasattr(cont, "open") else cont


def inspect_image_partitions(image_path: Path, recovery_keys: dict[int, str] | None = None) -> list[dict[str, Any]]:
    """Lista particiones de una imagen detectando volúmenes BitLocker (-FVE-FS-) y estado de desbloqueo."""
    from dissect.target import container as dt_container
    from dissect.target import filesystem as dt_filesystem

    keys = recovery_keys or {}
    results: list[dict[str, Any]] = []
    cont = dt_container.open(image_path)
    try:
        raw_stream = _open_container_stream(cont)
        try:
            for p_idx, off, sz, p_stream in _iter_raw_partitions(raw_stream):
                encrypted = _is_bitlocker_stream(p_stream)
                unlocked = not encrypted
                fs_label = ""
                if encrypted:
                    if p_idx in keys:
                        try:
                            dec = _unlock_bde_stream(p_stream, keys[p_idx])
                            unlocked = True
                            fs_obj = dt_filesystem.open(dec)
                            fs_label = _fs_label_from_obj(fs_obj)
                        except Exception:
                            unlocked = False
                else:
                    try:
                        p_stream.seek(0)
                        fs_obj = dt_filesystem.open(p_stream)
                        fs_label = _fs_label_from_obj(fs_obj)
                    except Exception:
                        fs_label = ""
                results.append({
                    "partition_index": p_idx,
                    "offset": off,
                    "size": sz,
                    "encrypted": encrypted,
                    "encryption_type": "bitlocker" if encrypted else None,
                    "unlocked": unlocked,
                    "fs_label": fs_label or ("BitLocker (bloqueado)" if encrypted and not unlocked else "desconocido"),
                })
        finally:
            if hasattr(raw_stream, "close"):
                raw_stream.close()
    finally:
        if hasattr(cont, "close"):
            cont.close()
    return results


def verify_bitlocker_unlock(image_path: Path, partition_index: int, recovery_key: str) -> bool:
    """Valida una clave BitLocker en modo solo lectura contra la partición indicada."""
    from dissect.target import container as dt_container
    from dissect.target import filesystem as dt_filesystem

    cont = dt_container.open(image_path)
    try:
        raw_stream = _open_container_stream(cont)
        try:
            parts = _iter_raw_partitions(raw_stream)
            match = next((p for p in parts if p[0] == partition_index), None)
            if not match:
                raise ValueError(f"Partición #{partition_index} no encontrada en la imagen")
            p_stream = match[3]
            if not _is_bitlocker_stream(p_stream):
                raise ValueError(f"La partición #{partition_index} no está cifrada con BitLocker")
            dec = _unlock_bde_stream(p_stream, recovery_key)
            dt_filesystem.open(dec)
            return True
        finally:
            if hasattr(raw_stream, "close"):
                raw_stream.close()
    finally:
        if hasattr(cont, "close"):
            cont.close()


def list_vss_snapshots(
    image_path: Path,
    partition_index: int = 0,
    recovery_keys: dict[int, str] | None = None,
) -> list[dict[str, Any]]:
    """Lista instantáneas VSS disponibles en una partición NTFS (lista vacía limpia si no hay)."""
    from dissect.target import container as dt_container
    from dissect.volume.vss import VSS
    from zoneinfo import ZoneInfo

    keys = recovery_keys or {}
    snapshots: list[dict[str, Any]] = []
    cont = dt_container.open(image_path)
    try:
        raw_stream = _open_container_stream(cont)
        try:
            parts = _iter_raw_partitions(raw_stream)
            match = next((p for p in parts if p[0] == partition_index), None)
            if not match:
                return []
            p_stream = match[3]
            try:
                if _is_bitlocker_stream(p_stream):
                    if partition_index not in keys:
                        return []
                    p_stream = _unlock_bde_stream(p_stream, keys[partition_index])

                vss = VSS(p_stream)
                stores = list(getattr(vss.catalog, "stores", []) or [])
            except Exception:
                return []

            madrid_tz = ZoneInfo("Europe/Madrid")
            for idx, store in enumerate(stores):
                ctime = getattr(store, "creation_time", None)
                utc_str = _ts_to_iso(ctime)
                mad_str = ""
                if utc_str:
                    try:
                        mad_str = datetime.fromisoformat(utc_str).astimezone(madrid_tz).strftime("%Y-%m-%d %H:%M:%S")
                    except Exception:
                        mad_str = utc_str
                snapshots.append({
                    "vss_index": idx,
                    "copy_id": str(getattr(store, "copy_identifier", "")),
                    "created_utc": utc_str,
                    "created_madrid": mad_str or "Fecha N/D",
                    "volume_size": int(getattr(store, "volume_size", 0) or 0),
                })
        finally:
            if hasattr(raw_stream, "close"):
                raw_stream.close()
    finally:
        if hasattr(cont, "close"):
            cont.close()
    return snapshots


class ForensicImageSession:
    """Sesión unificada de lectura sobre imagen forense usando Dissect + respaldo TSK CLI."""

    def __init__(
        self,
        image_path: Path,
        partition_index: int | None = None,
        vss_index: int | None = None,
        recovery_keys: dict[int, str] | None = None,
    ) -> None:
        self.image_path = image_path
        self.partition_index = partition_index
        self.vss_index = vss_index
        self.recovery_keys = recovery_keys or {}
        self.engine_name: str = "dissect"
        self.fs_handles: list[tuple[int, str, Any]] = []
        self.tsk_offsets: list[int] = []
        self._closables: list[Any] = []
        self._open()

    def close(self) -> None:
        for obj in reversed(self._closables):
            try:
                if hasattr(obj, "close"):
                    obj.close()
            except Exception:
                pass
        self._closables.clear()

    def __enter__(self) -> "ForensicImageSession":
        return self

    def __exit__(self, *_args: Any) -> None:
        self.close()

    @property
    def fs_labels(self) -> list[str]:
        return sorted({lbl for _, lbl, _ in self.fs_handles if lbl}) or (["TSK"] if self.tsk_offsets else [])

    def _open(self) -> None:
        if not self.image_path.is_file():
            raise FileNotFoundError(f"Imagen forense no encontrada: {self.image_path}")

        dissect_err: Exception | None = None
        try:
            self._open_with_dissect()
            if self.fs_handles:
                self.engine_name = "dissect"
                return
        except Exception as exc:
            dissect_err = exc
            msg = str(exc).lower()
            if self.image_path.suffix.lower() in E01_EXTS and (
                "segment" in msg or "ewf" in msg or "no such file" in msg or "e02" in msg
            ):
                raise RuntimeError(
                    "Imagen E01 incompleta: faltan archivos de segmento (.E02, .E03...) en la carpeta de origen"
                ) from exc
            logger.info("Dissect no pudo abrir %s directamente (%s); intentando respaldo TSK.", self.image_path.name, exc)

        # Respaldo automático con binarios oficiales de The Sleuth Kit (mmls/fls/icat)
        if self._open_with_tsk_cli():
            self.engine_name = "tsk_cli"
            return

        if dissect_err is not None:
            raise RuntimeError(f"No se pudo montar ni parsear la imagen {self.image_path.name}: {dissect_err}") from dissect_err
        raise RuntimeError(f"No se detectaron sistemas de archivos legibles en {self.image_path.name}.")

    def _open_with_dissect(self) -> None:
        from dissect.target import container as dt_container
        from dissect.target import filesystem as dt_filesystem

        cont = dt_container.open(self.image_path)
        self._closables.append(cont)
        raw_stream = _open_container_stream(cont)
        self._closables.append(raw_stream)

        parts = _iter_raw_partitions(raw_stream)
        for p_idx, off, _sz, p_stream in parts:
            if self.partition_index is not None and p_idx != self.partition_index:
                continue
            self._closables.append(p_stream)
            try:
                work_stream = p_stream
                if _is_bitlocker_stream(work_stream):
                    key = self.recovery_keys.get(p_idx)
                    if not key:
                        continue
                    work_stream = _unlock_bde_stream(work_stream, key)
                    self._closables.append(work_stream)

                if self.vss_index is not None:
                    from dissect.volume.vss import VSS

                    vss = VSS(work_stream)
                    stores = list(getattr(vss.catalog, "stores", []) or [])
                    if self.vss_index < 0 or self.vss_index >= len(stores):
                        raise ValueError(f"Instantánea VSS #{self.vss_index} no encontrada en partición #{p_idx}")
                    work_stream = stores[self.vss_index].open()
                    self._closables.append(work_stream)

                fs_obj = dt_filesystem.open(work_stream)
                self._closables.append(fs_obj)
                self.fs_handles.append((off, _fs_label_from_obj(fs_obj), fs_obj))
            except Exception:
                if self.vss_index is not None:
                    raise
                continue

    def _open_with_tsk_cli(self) -> bool:
        fls_exe = find_tsk_binary("fls")
        if not fls_exe:
            return False

        offsets: list[int] = []
        mmls_exe = find_tsk_binary("mmls")
        if mmls_exe:
            try:
                proc = subprocess.run(
                    [str(mmls_exe), str(self.image_path)],
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=20,
                    **hidden_subprocess_kwargs(),
                )
                if proc.returncode == 0:
                    for line in proc.stdout.splitlines():
                        m = re.match(r"^\s*\d+:\s+\S+\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+)$", line)
                        if m:
                            desc = m.group(4).lower()
                            if any(skip in desc for skip in ("unallocated", "meta", "table", "primary table", "safety")):
                                continue
                            offsets.append(int(m.group(1)))
            except Exception as exc:
                logger.debug("mmls falló sobre %s: %s", self.image_path, exc)

        if not offsets:
            offsets = [0]

        valid_offsets: list[int] = []
        for off in offsets:
            try:
                cmd = [str(fls_exe)]
                if off > 0:
                    cmd.extend(["-o", str(off)])
                cmd.append(str(self.image_path))
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=20,
                    **hidden_subprocess_kwargs(),
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    valid_offsets.append(off)
            except Exception:
                continue

        self.tsk_offsets = valid_offsets
        return bool(self.tsk_offsets)

    def _resolve_dissect_entry(self, fs_obj: Any, rel_path: str) -> Any:
        clean = rel_path.strip("/")
        if not clean:
            return fs_obj.get("/")
        return fs_obj.get(f"/{clean}")

    def list_dir(self, rel_path: str) -> list[ForensicVolumeEntry]:
        clean = rel_path.strip("/")
        if self.engine_name == "dissect":
            entries: list[ForensicVolumeEntry] = []
            for _off, lbl, fs_obj in self.fs_handles:
                try:
                    node = self._resolve_dissect_entry(fs_obj, clean)
                    if not node.is_dir():
                        continue
                    for raw_child in node.iterdir():
                        if isinstance(raw_child, str):
                            name = raw_child
                            if not name or name in (".", "..", "$OrphanFiles"):
                                continue
                            cpath = f"/{clean}/{name}" if clean else f"/{name}"
                            child = fs_obj.get(cpath)
                        else:
                            child = raw_child
                            name = str(getattr(child, "name", "") or "")
                            if not name or name in (".", "..", "$OrphanFiles"):
                                continue
                            cpath = f"/{clean}/{name}" if clean else f"/{name}"
                        is_d = bool(child.is_dir())
                        st = None
                        try:
                            st = child.stat()
                        except Exception:
                            st = None
                        size_b = 0 if is_d else int(getattr(st, "st_size", 0) or 0)
                        entries.append(
                            ForensicVolumeEntry(
                                name=name,
                                path=cpath,
                                is_dir=is_d,
                                size=size_b,
                                modified_utc=_ts_to_iso(getattr(st, "st_mtime", None)),
                                accessed_utc=_ts_to_iso(getattr(st, "st_atime", None)),
                                created_utc=_ts_to_iso(getattr(st, "st_ctime", None)),
                                fs_label=lbl,
                            )
                        )
                    entries.sort(key=lambda e: (not e.is_dir, e.name.lower()))
                    return entries
                except Exception:
                    continue
            return []

        return self._tsk_list_dir(clean)

    def _tsk_list_dir(self, clean: str, dir_inode: str | None = None) -> list[ForensicVolumeEntry]:
        fls_exe = find_tsk_binary("fls")
        if not fls_exe or not self.tsk_offsets:
            return []

        entries: list[ForensicVolumeEntry] = []
        off = self.tsk_offsets[0]

        if clean and not dir_inode:
            # Resolver inodo recorriendo partes de la ruta desde /
            parts = [p for p in PurePosixPath(clean).parts if p not in ("", "/")]
            cur_inode: str | None = None
            for part in parts:
                children = self._tsk_list_dir("", dir_inode=cur_inode)
                match = next((c for c in children if c.name.lower() == part.lower() and c.is_dir), None)
                if not match or not match.inode:
                    return []
                cur_inode = match.inode
            dir_inode = cur_inode

        cmd = [str(fls_exe), "-l"]
        if off > 0:
            cmd.extend(["-o", str(off)])
        cmd.append(str(self.image_path))
        if dir_inode:
            cmd.append(dir_inode)

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=30,
            **hidden_subprocess_kwargs(),
        )
        if proc.returncode != 0:
            return []

        for line in proc.stdout.splitlines():
            parts_tab = line.split("\t")
            if len(parts_tab) < 2:
                continue
            head = parts_tab[0].strip()
            name = parts_tab[1].strip()
            if not name or name in (".", "..", "$OrphanFiles") or "*" in head:
                continue
            # Formato fls -l: "r/r 123-128-1:\tfilename\t..."
            m = re.match(r"^([drlv\-]/[drlv\-])\s+([^:\s]+):", head)
            if not m:
                continue
            kind, inode = m.group(1), m.group(2)
            is_d = kind.startswith("d/")
            size_b = 0
            if not is_d and len(parts_tab) >= 6:
                try:
                    size_b = int(parts_tab[5].strip())
                except ValueError:
                    size_b = 0
            cpath = f"/{clean}/{name}" if clean else f"/{name}"
            entries.append(
                ForensicVolumeEntry(
                    name=name,
                    path=cpath,
                    is_dir=is_d,
                    size=size_b,
                    modified_utc=parts_tab[2].strip() if len(parts_tab) > 2 else "",
                    accessed_utc=parts_tab[3].strip() if len(parts_tab) > 3 else "",
                    created_utc=parts_tab[4].strip() if len(parts_tab) > 4 else "",
                    inode=inode,
                    fs_label="TSK",
                )
            )
        entries.sort(key=lambda e: (not e.is_dir, e.name.lower()))
        return entries

    def read_file_bytes(self, rel_path: str, offset: int = 0, length: int | None = None) -> tuple[bytes, int, str]:
        clean = rel_path.strip("/")
        if self.engine_name == "dissect":
            for _off, _lbl, fs_obj in self.fs_handles:
                try:
                    node = self._resolve_dissect_entry(fs_obj, clean)
                    if not node.is_file():
                        continue
                    st = node.stat()
                    total_size = int(getattr(st, "st_size", 0) or 0)
                    mtime_iso = _ts_to_iso(getattr(st, "st_mtime", None))
                    with node.open() as fh:
                        if offset > 0:
                            fh.seek(offset)
                        data = fh.read() if length is None else fh.read(length)
                    return data or b"", total_size, mtime_iso
                except Exception:
                    continue
            raise FileNotFoundError(f"Archivo no encontrado en imagen: /{clean}")

        # Respaldo icat.exe
        icat_exe = find_tsk_binary("icat")
        if not icat_exe or not self.tsk_offsets:
            raise FileNotFoundError(f"No hay icat.exe disponible para leer /{clean}")
        parent = str(PurePosixPath(clean).parent)
        parent_clean = "" if parent in (".", "/") else parent
        fname = PurePosixPath(clean).name
        items = self._tsk_list_dir(parent_clean)
        target = next((it for it in items if not it.is_dir and it.name.lower() == fname.lower()), None)
        if not target or not target.inode:
            raise FileNotFoundError(f"Archivo /{clean} no localizado en la imagen")

        off = self.tsk_offsets[0]
        cmd = [str(icat_exe)]
        if off > 0:
            cmd.extend(["-o", str(off)])
        cmd.extend([str(self.image_path), target.inode])
        proc = subprocess.run(cmd, capture_output=True, timeout=60, **hidden_subprocess_kwargs())
        if proc.returncode != 0:
            raise RuntimeError(f"icat falló leyendo /{clean}: {proc.stderr.decode('utf-8', 'replace')}")
        raw = proc.stdout or b""
        sliced = raw[offset:] if length is None else raw[offset : offset + length]
        return sliced, len(raw), target.modified_utc

    def read_file_sha256(self, rel_path: str, chunk: bytes, total_size: int, max_full_bytes: int = 100 * 1024 * 1024) -> tuple[str, str]:
        h = hashlib.sha256()
        if total_size > max_full_bytes:
            h.update(chunk)
            return h.hexdigest(), "chunk"
        clean = rel_path.strip("/")
        if self.engine_name == "dissect":
            for _off, _lbl, fs_obj in self.fs_handles:
                try:
                    node = self._resolve_dissect_entry(fs_obj, clean)
                    if not node.is_file():
                        continue
                    with node.open() as fh:
                        while blk := fh.read(1024 * 1024):
                            h.update(blk)
                    return h.hexdigest(), "file"
                except Exception:
                    continue
        data, _, _ = self.read_file_bytes(rel_path, 0, None)
        h.update(data)
        return h.hexdigest(), "file"

    def iter_files_recursive(
        self,
        max_files: int = 50000,
        excluded_dirs: tuple[str, ...] = (),
    ) -> Iterator[tuple[str, str, int, str | None, float | None, str, int, Callable[[], bytes]]]:
        """Recorre archivos regulares sin cargar todo en memoria."""
        emitted = 0
        if self.engine_name == "dissect":
            for offset_bytes, fs_label, fs_obj in self.fs_handles:
                stack: list[str] = ["/"]
                visited: set[str] = set()
                while stack and emitted < max_files:
                    cur = stack.pop()
                    if cur in visited:
                        continue
                    visited.add(cur)
                    cur_low = cur.lower()
                    if any(noise.rstrip("/") == cur_low.rstrip("/") or noise in f"{cur_low}/" for noise in excluded_dirs):
                        continue
                    try:
                        node = self._resolve_dissect_entry(fs_obj, cur)
                        children = list(node.iterdir())
                    except Exception:
                        continue
                    for raw_child in children:
                        if emitted >= max_files:
                            break
                        try:
                            if isinstance(raw_child, str):
                                name = raw_child
                                if not name or name in (".", "..", "$OrphanFiles"):
                                    continue
                                full_path = f"{cur.rstrip('/')}/{name}" if cur != "/" else f"/{name}"
                                child = fs_obj.get(full_path)
                            else:
                                child = raw_child
                                name = str(getattr(child, "name", "") or "")
                                if not name or name in (".", "..", "$OrphanFiles"):
                                    continue
                                full_path = f"{cur.rstrip('/')}/{name}" if cur != "/" else f"/{name}"
                            if child.is_dir():
                                stack.append(full_path)
                            elif child.is_file():
                                st = child.stat()
                                size_b = int(getattr(st, "st_size", 0) or 0)
                                raw_mtime = getattr(st, "st_mtime", None)
                                mtime_iso = _ts_to_iso(raw_mtime) or None
                                mtime_ep = _ts_to_epoch(raw_mtime)

                                def _make_reader(c_entry: Any = child) -> Callable[[], bytes]:
                                    def _read() -> bytes:
                                        with c_entry.open() as fh:
                                            return fh.read()
                                    return _read

                                emitted += 1
                                yield (full_path, name, size_b, mtime_iso, mtime_ep, fs_label, offset_bytes, _make_reader())
                        except Exception:
                            continue
            return

        # Respaldo TSK CLI (recursivo via fls -r -l)
        fls_exe = find_tsk_binary("fls")
        icat_exe = find_tsk_binary("icat")
        if not fls_exe:
            return
        for off in self.tsk_offsets:
            cmd = [str(fls_exe), "-r", "-p", "-l"]
            if off > 0:
                cmd.extend(["-o", str(off)])
            cmd.append(str(self.image_path))
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=120,
                **hidden_subprocess_kwargs(),
            )
            if proc.returncode != 0:
                continue
            for line in proc.stdout.splitlines():
                if emitted >= max_files:
                    break
                parts_tab = line.split("\t")
                if len(parts_tab) < 2:
                    continue
                head = parts_tab[0].strip()
                raw_path = parts_tab[1].strip()
                if "*" in head or not raw_path:
                    continue
                m = re.match(r"^r/r\s+([^:\s]+):", head)
                if not m:
                    continue
                inode = m.group(1)
                full_path = f"/{raw_path.lstrip('/')}"
                name = PurePosixPath(full_path).name
                size_b = 0
                if len(parts_tab) >= 6:
                    try:
                        size_b = int(parts_tab[5].strip())
                    except ValueError:
                        size_b = 0

                def _make_tsk_reader(in_id: str = inode, p_off: int = off) -> Callable[[], bytes]:
                    def _read() -> bytes:
                        if not icat_exe:
                            return b""
                        c = [str(icat_exe)]
                        if p_off > 0:
                            c.extend(["-o", str(p_off)])
                        c.extend([str(self.image_path), in_id])
                        p = subprocess.run(c, capture_output=True, timeout=60, **hidden_subprocess_kwargs())
                        return p.stdout if p.returncode == 0 else b""
                    return _read

                emitted += 1
                yield (full_path, name, size_b, None, None, "TSK", off, _make_tsk_reader())


def run_tsk_recover(image_path: Path, dest_dir: Path, offset_sectors: int = 0) -> tuple[bool, str]:
    """Ejecuta tsk_recover.exe para extracción profunda de borrados o recuperación completa."""
    exe = find_tsk_binary("tsk_recover")
    if not exe:
        return False, "tsk_recover.exe no disponible."
    dest_dir.mkdir(parents=True, exist_ok=True)
    cmd = [str(exe), "-a"]
    if offset_sectors > 0:
        cmd.extend(["-o", str(offset_sectors)])
    cmd.extend([str(image_path), str(dest_dir)])
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=300,
        **hidden_subprocess_kwargs(),
    )
    if proc.returncode != 0:
        return False, (proc.stderr or proc.stdout or f"exit {proc.returncode}")[:500]
    return True, (proc.stdout or "OK")[:500]
