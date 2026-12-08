"""Gestor de ejecución en paralelo, detección automática de SO, extracción previa y WebSocket."""

import asyncio
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict
import os
import plistlib
from pathlib import Path
import sys
import threading
from typing import Any

from fastapi import WebSocket

from backend.core.artifact_registry import artifact_registry
from backend.core.audit import log_audit_event, utc_now_iso
from backend.core.os_profiler import OSProfiler
from backend.core.correlator import IncidentCorrelator
from backend.core.database import get_case_db, get_global_db
from backend.modules.evidence_tsk import (
    E01_EXTS,
    EXCLUDED_OS_NOISE_DIRS,
    MAX_EXTRACT_FILES,
    _detect_fs_label,
    _import_forensic_libs,
    _is_relevant_forensic_file,
    _open_ewf_img_info,
    _open_filesystems,
)
from backend.modules.registry import get_saved_tool_path, plugin_registry

IMAGE_EXTS = {".e01", ".ex01", ".dd", ".raw", ".img", ".001", ".vmdk", ".vhd"}


class ConnectionManager:
    """Administra conexiones WebSocket por case_id."""

    def __init__(self) -> None:
        self._connections: dict[str, list[WebSocket]] = {}

    async def connect(self, case_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        self._connections.setdefault(case_id, []).append(websocket)

    def disconnect(self, case_id: str, websocket: WebSocket) -> None:
        conns = self._connections.get(case_id, [])
        if websocket in conns:
            conns.remove(websocket)

    async def broadcast(self, case_id: str, message: dict[str, Any]) -> None:
        for ws in list(self._connections.get(case_id, [])):
            try:
                await ws.send_json(message)
            except Exception:
                self.disconnect(case_id, ws)


ws_manager = ConnectionManager()


_ANALYSIS_STATUS: dict[str, dict[str, Any]] = {}
_STATUS_LOCK = threading.Lock()


def get_analysis_status(case_id: str) -> dict[str, Any]:
    with _STATUS_LOCK:
        st = _ANALYSIS_STATUS.get(case_id)
        if st:
            return dict(st)
    return {
        "case_id": case_id,
        "status": "idle",
        "current_module": "",
        "completed_modules": 0,
        "total_modules": 0,
        "started_at": "",
        "message": "",
        "error_detail": "",
    }


def _set_analysis_status(case_id: str, **updates: Any) -> dict[str, Any]:
    with _STATUS_LOCK:
        cur = _ANALYSIS_STATUS.setdefault(
            case_id,
            {
                "case_id": case_id,
                "status": "idle",
                "current_module": "",
                "completed_modules": 0,
                "total_modules": 0,
                "started_at": "",
                "message": "",
                "error_detail": "",
            },
        )
        cur.update(updates)
        return dict(cur)


def current_host_os() -> str:
    return "windows" if sys.platform == "win32" else "linux"


def _save_case_os_metadata(case_db_path: Path | None, info: dict[str, str]) -> None:
    if case_db_path and case_db_path.is_file():
        now = utc_now_iso()
        with get_case_db(case_db_path) as conn:
            for k, v in info.items():
                conn.execute(
                    "INSERT OR REPLACE INTO case_metadata (key, value, updated_at_utc) VALUES (?, ?, ?)",
                    (k, v, now),
                )


def _parse_macos_system_version(raw_bytes: bytes) -> str:
    try:
        data = plistlib.loads(raw_bytes)
        pname = str(data.get("ProductName") or "macOS").strip()
        pver = str(data.get("ProductVersion") or "").strip()
        pbuild = str(data.get("ProductBuildVersion") or "").strip()
        label = f"{pname} {pver}".strip()
        if pbuild:
            label = f"{label} ({pbuild})"
        return label
    except Exception:
        return ""


def _read_tsk_small_file(fs_info: Any, path: str, max_bytes: int = 4096) -> str:
    try:
        f = fs_info.open(path)
        size = min(int(getattr(getattr(f, "info", None), "meta", None).size or 0), max_bytes)
        if size <= 0:
            return ""
        return f.read_random(0, size).decode("utf-8", errors="replace")
    except Exception:
        return ""


def detect_evidence_os(evidence_path: Path, case_db_path: Path | None = None) -> dict[str, str]:
    """Detecta automáticamente si la evidencia es Windows, Linux/Unix o indeterminada y guarda en case_metadata."""
    info = {"target_os": "unknown", "os_label": "No consta en la evidencia analizada", "hostname": ""}

    if evidence_path.is_dir():
        has_win = (
            (evidence_path / "Windows").is_dir()
            or any(evidence_path.rglob("*.evtx"))
            or any(evidence_path.rglob("NTUSER.DAT"))
        )
        has_macos = (
            (evidence_path / "System" / "Library" / "CoreServices" / "SystemVersion.plist").is_file()
            or ((evidence_path / "Applications").is_dir() and (evidence_path / "Users").is_dir())
            or any(evidence_path.rglob("Library/Safari/*"))
            or any(evidence_path.rglob("Library/Preferences/*"))
            or any(evidence_path.rglob("About Stacks.pdf"))
            or any(evidence_path.rglob(".DS_Store"))
        )
        has_linux = (
            (evidence_path / "etc").is_dir()
            or (evidence_path / "private" / "etc").is_dir()
            or (evidence_path / "var" / "log").is_dir()
            or (evidence_path / "private" / "var" / "log").is_dir()
            or (evidence_path / "home").is_dir()
            or any(evidence_path.rglob("os-release"))
            or any(evidence_path.rglob("auth.log*"))
            or any(evidence_path.rglob("kernel.log*"))
            or any(evidence_path.rglob(".bash_history"))
            or any(evidence_path.rglob("*.trashinfo"))
        )
        if has_macos:
            sys_plist = evidence_path / "System" / "Library" / "CoreServices" / "SystemVersion.plist"
            label = _parse_macos_system_version(sys_plist.read_bytes()) if sys_plist.is_file() else ""
            info = {"target_os": "macos", "os_label": label or "macOS / OS X", "hostname": ""}
        elif has_win and not has_linux:
            info = {"target_os": "windows", "os_label": "Microsoft Windows", "hostname": ""}
        elif has_linux:
            os_rel = next(evidence_path.rglob("os-release"), None)
            pretty = "Linux / Unix"
            if os_rel and os_rel.is_file():
                for line in os_rel.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.startswith("PRETTY_NAME="):
                        pretty = line.split("=", 1)[1].strip().strip('"')
                        break
            hn_file = next(evidence_path.rglob("hostname"), None)
            hn = hn_file.read_text(encoding="utf-8", errors="replace").strip() if hn_file and hn_file.is_file() else ""
            info = {"target_os": "linux", "os_label": pretty, "hostname": hn}

    elif evidence_path.is_file() and evidence_path.suffix.lower() in IMAGE_EXTS:
        ewf_handle = None
        img_info = None
        try:
            is_e01 = evidence_path.suffix.lower() in E01_EXTS
            pytsk3, pyewf = _import_forensic_libs(require_pyewf=is_e01)
            if is_e01:
                img_info, ewf_handle = _open_ewf_img_info(pytsk3, pyewf, evidence_path)
            else:
                img_info = pytsk3.Img_Info(str(evidence_path))

            fs_handles = _open_filesystems(pytsk3, img_info)
            for _offset, fs_info in fs_handles:
                fs_label = _detect_fs_label(pytsk3, fs_info)
                try:
                    root_names = {
                        (
                            e.info.name.name.decode("utf-8", errors="replace")
                            if isinstance(e.info.name.name, (bytes, bytearray))
                            else str(e.info.name.name)
                        ).lower()
                        for e in fs_info.open_dir("/")
                    }
                except Exception:
                    root_names = set()

                if "windows" in root_names or ("ntfs" in fs_label.lower() and "users" in root_names and "etc" not in root_names):
                    info = {"target_os": "windows", "os_label": f"Microsoft Windows ({fs_label})", "hostname": ""}
                    break

                is_macos = (
                    fs_label.upper() in ("HFS+", "APFS")
                    or ("applications" in root_names and "users" in root_names)
                    or ("system" in root_names and "library" in root_names)
                    or ".ds_store" in root_names
                )
                if is_macos:
                    plist_raw = b""
                    try:
                        pf = fs_info.open("/System/Library/CoreServices/SystemVersion.plist")
                        psize = min(int(getattr(getattr(pf, "info", None), "meta", None).size or 0), 16384)
                        if psize > 0:
                            plist_raw = pf.read_random(0, psize)
                    except Exception:
                        pass
                    pretty = _parse_macos_system_version(plist_raw) or f"macOS ({fs_label})"
                    hn = _read_tsk_small_file(fs_info, "/private/etc/hostname").strip()
                    info = {"target_os": "macos", "os_label": pretty, "hostname": hn}
                    break

                is_unix_or_linux = (
                    fs_label.lower() in ("ext2", "ext3", "ext4", "ext")
                    or bool(root_names & {"etc", "var", "home", "private", "usr", "sbin", "bin"})
                )
                if is_unix_or_linux:
                    os_rel_txt = _read_tsk_small_file(fs_info, "/etc/os-release")
                    pretty = f"Linux / Unix ({fs_label})"
                    for line in os_rel_txt.splitlines():
                        if line.startswith("PRETTY_NAME="):
                            pretty = f"{line.split('=', 1)[1].strip().strip('"')} ({fs_label})"
                            break
                    hn = (
                        _read_tsk_small_file(fs_info, "/etc/hostname").strip()
                        or _read_tsk_small_file(fs_info, "/private/etc/hostname").strip()
                    )
                    info = {"target_os": "linux", "os_label": pretty, "hostname": hn}
                    break
        except Exception as exc:
            print(f"[detect_evidence_os] Aviso con pytsk3/pyewf en {evidence_path}: {exc}", file=sys.stderr)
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

        if info["target_os"] == "unknown":
            try:
                from dissect.target import Target  # type: ignore

                t = Target.open(str(evidence_path))
                os_val = str(getattr(t, "os", "") or "").lower()
                hn = str(getattr(t, "hostname", "") or "")
                ver = str(getattr(t, "version", "") or "")
                if "win" in os_val:
                    info = {"target_os": "windows", "os_label": f"Windows {ver}".strip(), "hostname": hn}
                elif any(k in os_val for k in ("linux", "ubuntu", "debian", "centos", "rhel", "fedora", "macos", "darwin")):
                    info = {"target_os": "linux", "os_label": f"{os_val} {ver}".strip(), "hostname": hn}
            except Exception as exc:
                print(f"[detect_evidence_os] Aviso con dissect.target en {evidence_path}: {exc}", file=sys.stderr)

    _save_case_os_metadata(case_db_path, info)
    return info


def _has_extracted_emails(extract_dir: Path) -> bool:
    for p in extract_dir.rglob("*"):
        if p.is_file():
            nl = p.name.lower()
            if nl.endswith((".emlx", ".eml", ".mbox", ".mbx", ".pst", ".ost", ".msg")) or nl in ("inbox", "sent", "drafts"):
                return True
    return False


def extract_key_artifacts_from_image(
    image_path: Path,
    extract_dir: Path,
    target_os: str = "unknown",
    max_files: int = MAX_EXTRACT_FILES,
    force_email_extract: bool = False,
    force_reextract: bool = False,
) -> Path:
    """Extrae artefactos clave Windows/Linux/Unix/macOS desde .E01/.dd/.raw vía pyewf + pytsk3 (con fallback offset=0)."""
    # Extracción incremental: solo omite archivos ya extraídos con idéntico tamaño (salvo force_reextract=True)

    extract_dir.mkdir(parents=True, exist_ok=True)
    is_e01 = image_path.suffix.lower() in E01_EXTS
    pytsk3, pyewf = _import_forensic_libs(require_pyewf=is_e01)

    ewf_handle = None
    img_info = None
    extracted = 0

    try:
        if is_e01:
            img_info, ewf_handle = _open_ewf_img_info(pytsk3, pyewf, image_path)
        else:
            img_info = pytsk3.Img_Info(str(image_path))

        fs_handles = _open_filesystems(pytsk3, img_info)
        reg_type = getattr(pytsk3, "TSK_FS_META_TYPE_REG", 1)
        dir_type = getattr(pytsk3, "TSK_FS_META_TYPE_DIR", 2)

        candidate_roots = (
            ["/etc", "/private/etc", "/var/log", "/private/var/log", "/home", "/root", "/Users"]
            if target_os == "linux"
            else [
                "/Windows/System32/config",
                "/Windows/System32/winevt/Logs",
                "/Windows/Prefetch",
                "/$Recycle.Bin",
                "/Users",
                "/etc",
                "/private/etc",
                "/var/log",
                "/private/var/log",
                "/home",
                "/root",
            ]
        )

        for _offset_bytes, fs_info in fs_handles:
            seed_dirs: list[str] = []
            for rpath in candidate_roots:
                try:
                    fs_info.open_dir(path=rpath)
                    seed_dirs.append(rpath)
                except Exception:
                    continue
            if not seed_dirs:
                seed_dirs = ["/"]

            stack = list(reversed(seed_dirs))
            visited_dirs: set[str] = set()

            while stack and extracted < max_files:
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
                    if extracted >= max_files:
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
                            _user_magic_dirs = ("/users/", "/home/", "/desktop", "/documents", "/downloads", "/temp")
                            should_extract = _is_relevant_forensic_file(full_path, name_str, size_b) or (
                                0 < size_b <= 250 * 1024 * 1024 and artifact_registry.match_path(full_path, target_os) is not None
                            )
                            if not should_extract and 0 < size_b <= 50 * 1024 * 1024 and any(d in full_path.lower() for d in _user_magic_dirs):
                                try:
                                    hdr = entry.read_random(0, min(16, size_b))
                                    if artifact_registry.match_magic_bytes(hdr, target_os) is not None:
                                        should_extract = True
                                except Exception:
                                    pass
                            if should_extract:
                                rel = full_path.lstrip("/\\").replace(":", "")
                                dest = extract_dir / rel
                                if not force_reextract and dest.is_file() and dest.stat().st_size == size_b:
                                    continue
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
                                mtime_raw = getattr(meta, "mtime", None)
                                if mtime_raw and float(mtime_raw) > 0:
                                    mt = float(mtime_raw)
                                    os.utime(dest, (mt, mt))
                                extracted += 1
                    except Exception:
                        continue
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

    return extract_dir


def run_modules_parallel(
    case_id: str,
    case_db_path: Path,
    evidence_path: Path,
    output_dir: Path,
    module_ids: list[str],
    actor: str = "system",
    evidence_id: str | None = None,
    max_workers: int = 4,
    loop: asyncio.AbstractEventLoop | None = None,
) -> dict[str, Any]:
    """Ejecuta módulos compatibles en paralelo, omitiendo limpiamente (skipped) los incompatibles."""

    def emit(payload: dict[str, Any]) -> None:
        if loop and loop.is_running():
            asyncio.run_coroutine_threadsafe(ws_manager.broadcast(case_id, payload), loop)

    _set_analysis_status(
        case_id,
        status="running",
        current_module="",
        completed_modules=0,
        total_modules=len(module_ids),
        started_at=utc_now_iso(),
        message=f"Iniciando análisis (0/{len(module_ids)})...",
        error_detail="",
    )
    emit({"type": "task_started", "case_id": case_id, "modules": module_ids, "timestamp_utc": utc_now_iso()})

    os_profile = OSProfiler.profile(evidence_path)
    if os_profile.os_family != "unknown":
        OSProfiler.save_to_case_db(case_db_path, os_profile, evidence_id=evidence_id)
        os_info = {"target_os": os_profile.os_family, "os_label": os_profile.os_label, "hostname": os_profile.hostname}
    else:
        os_info = detect_evidence_os(evidence_path, case_db_path)
    target_os = os_info["target_os"]
    host_os = current_host_os()

    extracted_dir: Path | None = None
    needs_extract = evidence_path.is_file() and evidence_path.suffix.lower() in IMAGE_EXTS and any(
        m not in ("tsk_evidence", "dissect_runner", "mac_apt") for m in module_ids
    )
    if needs_extract:
        _set_analysis_status(case_id, current_module="pre_extract_image", message="Extrayendo artefactos de la imagen...")
        emit({"type": "module_started", "module_id": "pre_extract_image", "timestamp_utc": utc_now_iso()})
        target_extract = case_db_path.parent / "extracted" / (evidence_id or evidence_path.stem)
        try:
            extracted_dir = extract_key_artifacts_from_image(
                evidence_path,
                target_extract,
                target_os=target_os,
                force_email_extract=("email_parser" in module_ids),
            )
            extracted_files = sum(1 for p in extracted_dir.rglob("*") if p.is_file())
            if target_os == "unknown" and extracted_files > 0:
                os_info = detect_evidence_os(extracted_dir, case_db_path)
                target_os = os_info["target_os"]
            emit(
                {
                    "type": "module_finished",
                    "result": {
                        "module_id": "pre_extract_image",
                        "success": True,
                        "records_ingested": extracted_files,
                    },
                    "timestamp_utc": utc_now_iso(),
                }
            )
        except Exception as exc:
            err_msg = str(exc)
            print(f"[pre_extract_image] ERROR en {evidence_path}: {err_msg}", file=sys.stderr)
            log_audit_event(
                case_db_path,
                actor,
                "pre_extract_image",
                "pre_extract_image",
                details={"error": err_msg, "evidence": str(evidence_path)},
                status="error",
            )
            emit(
                {
                    "type": "module_finished",
                    "result": {
                        "module_id": "pre_extract_image",
                        "success": False,
                        "error_message": err_msg,
                    },
                    "timestamp_utc": utc_now_iso(),
                }
            )

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_map = {}
        for mid in module_ids:
            plugin = plugin_registry.get(mid)
            if not plugin:
                results.append({"module_id": mid, "success": True, "skipped": True, "skip_reason": "Módulo no registrado"})
                continue

            if host_os not in plugin.supported_host_os:
                reason = f"Omitido: {mid} solo soporta host {plugin.supported_host_os} (host actual: {host_os})."
                log_audit_event(case_db_path, actor, "module_skipped", mid, details={"reason": reason}, status="skipped")
                res_dict = {"module_id": mid, "success": True, "skipped": True, "skip_reason": reason}
                results.append(res_dict)
                emit({"type": "module_finished", "result": res_dict, "timestamp_utc": utc_now_iso()})
                continue

            if target_os != "unknown" and "any" not in plugin.supported_target_os and target_os not in plugin.supported_target_os:
                reason = f"Omitido: {mid} es para evidencias {plugin.supported_target_os} (evidencia detectada: {target_os})."
                log_audit_event(case_db_path, actor, "module_skipped", mid, details={"reason": reason}, status="skipped")
                res_dict = {"module_id": mid, "success": True, "skipped": True, "skip_reason": reason}
                results.append(res_dict)
                emit({"type": "module_finished", "result": res_dict, "timestamp_utc": utc_now_iso()})
                continue

            target_path = evidence_path if mid in ("tsk_evidence", "dissect_runner", "mac_apt") else (extracted_dir or evidence_path)
            saved_exe = get_saved_tool_path(plugin_registry, mid)
            st_cur = get_analysis_status(case_id)
            _set_analysis_status(case_id, current_module=mid, message=f"Analizando: {mid} ({st_cur['completed_modules']}/{len(module_ids)})...")
            emit({"type": "module_started", "module_id": mid, "timestamp_utc": utc_now_iso()})
            fut = executor.submit(
                plugin.run,
                case_db_path=case_db_path,
                evidence_path=target_path,
                output_dir=output_dir,
                actor=actor,
                evidence_id=evidence_id,
                custom_path=saved_exe,
                target_os=target_os,
            )
            future_map[fut] = mid

        for fut in as_completed(future_map):
            mid = future_map[fut]
            try:
                res = fut.result()
                res_dict = asdict(res)
            except Exception as exc:
                res_dict = {"module_id": mid, "success": False, "error_message": str(exc)}
            results.append(res_dict)
            st_cur = get_analysis_status(case_id)
            done_n = st_cur["completed_modules"] + 1
            _set_analysis_status(case_id, completed_modules=done_n)
            emit({"type": "module_finished", "result": res_dict, "timestamp_utc": utc_now_iso()})

    alerts: list[Any] = []
    corr_error = ""
    try:
        correlator = IncidentCorrelator(case_db_path)
        alerts = correlator.run_all(actor=actor)
    except Exception as exc:
        corr_error = f"correlator: {exc}"

    err_msgs = [
        f"{r.get('module_id', 'modulo')}: {r.get('error_message') or 'Error desconocido'}"
        for r in results
        if not r.get("success", True) and not r.get("skipped", False)
    ]
    if corr_error:
        err_msgs.append(corr_error)

    had_errors = len(err_msgs) > 0
    error_detail = " | ".join(err_msgs)[:500]
    if had_errors:
        log_audit_event(
            case_db_path,
            actor,
            "analysis_error",
            "task_runner",
            command=error_detail,
            details={"errors": err_msgs},
            status="error",
        )

    total_ingested = sum(int(r.get("records_ingested") or 0) for r in results)
    final_status = "error" if had_errors else "completed"
    final_msg = f"Análisis finalizado con errores: {error_detail}" if had_errors else "Análisis completado"
    _set_analysis_status(
        case_id,
        status=final_status,
        current_module="",
        completed_modules=len(module_ids),
        message=final_msg,
        error_detail=error_detail,
    )
    try:
        with get_global_db() as gconn:
            gconn.execute(
                "UPDATE cases SET status = ? WHERE case_id = ?",
                ("Error" if had_errors else "Analizado", case_id),
            )
    except Exception:
        pass
    emit(
        {
            "type": "task_completed",
            "case_id": case_id,
            "status": final_status,
            "error_detail": error_detail,
            "total_artifacts": total_ingested,
            "results": results,
            "alerts_generated": len(alerts),
            "target_os": target_os,
            "timestamp_utc": utc_now_iso(),
        }
    )
    return {"results": results, "alerts_generated": len(alerts), "target_os": target_os, "status": final_status}
