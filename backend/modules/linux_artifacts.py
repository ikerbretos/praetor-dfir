"""Módulo nativo 100% Python para artefactos forenses de cualquier distribución Linux (Debian/Ubuntu, RHEL/CentOS/Fedora)."""

from datetime import datetime, timezone
import gzip
import re
from pathlib import Path
from typing import Any

from backend.core.database import get_case_db
from backend.core.taxonomy import classify_artifact
from backend.modules.base import ForensicPlugin, PluginRunResult, PluginStatus
from backend.modules.common import finish_module_run, insert_artifacts_batch, start_module_run

EXCLUDED_OS_DIRS = (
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

PERSISTENCE_PATH_PREFIXES = (
    "/etc/cron.d/",
    "/etc/cron.daily/",
    "/etc/cron.hourly/",
    "/etc/cron.weekly/",
    "/etc/cron.monthly/",
    "/var/spool/cron/",
    "/etc/systemd/system/",
    "/etc/init.d/",
)

PERSISTENCE_EXACT_SUFFIXES = ("/etc/crontab", "/etc/rc.local")

DOC_EXTENSIONS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".odt", ".eml", ".mbox"}
USER_DOC_DIRS = ("/desktop/", "/documents/", "/downloads/", "/.thunderbird/")

MONTH_MAP = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}


def _file_mtime_iso(path: Path) -> str | None:
    try:
        mt = path.stat().st_mtime
        if mt and mt > 0:
            return datetime.fromtimestamp(mt, tz=timezone.utc).isoformat()
    except OSError:
        pass
    return None


def _file_mtime_year(path: Path) -> int | None:
    try:
        mt = path.stat().st_mtime
        if mt and mt > 0:
            return datetime.fromtimestamp(mt, tz=timezone.utc).year
    except OSError:
        pass
    return None


def _read_lines(path: Path) -> list[str]:
    try:
        if path.suffix.lower() == ".gz":
            with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
                return f.read().splitlines()
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return []


class LinuxArtifactsPlugin(ForensicPlugin):
    module_id = "linux_artifacts"
    name = "Artefactos Linux / Ubuntu (Nativo)"
    category = "linux"
    description = (
        "Parser nativo multi-distro (Ubuntu/Debian/RHEL/Fedora) de logs de autenticación y USB, "
        "historial de comandos, persistencia real, Papelera (.trashinfo), paquetes y documentos."
    )
    executable_name = "python"
    download_url = "https://www.kernel.org/"
    report_category = "Actividad y Logs Linux"
    report_priority = 2
    supported_host_os = ["windows", "linux"]
    supported_target_os = ["linux"]

    def check_availability(self, custom_path: str | None = None) -> PluginStatus:
        return PluginStatus(
            module_id=self.module_id,
            name=self.name,
            category=self.category,
            description=self.description,
            executable_name="python (nativo)",
            download_url=self.download_url,
            is_available=True,
            resolved_path="nativo",
            version="Python nativo 100%",
            supported_host_os=list(self.supported_host_os),
            supported_target_os=list(self.supported_target_os),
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
        if not evidence_path.is_dir():
            return PluginRunResult(
                module_id=self.module_id,
                success=True,
                skipped=True,
                skip_reason="Se requiere carpeta o extracción Linux.",
            )

        run_id = start_module_run(case_db_path, self.module_id, evidence_id, f"linux_scan {evidence_path}")
        with get_case_db(case_db_path) as conn:
            conn.execute(
                "DELETE FROM timeline_events WHERE source = ? AND COALESCE(evidence_id, '') = ?",
                (self.module_id, evidence_id or ""),
            )
            conn.execute(
                "DELETE FROM artifacts WHERE source_module = ? AND COALESCE(evidence_id, '') = ?",
                (self.module_id, evidence_id or ""),
            )

        rows: list[dict[str, Any]] = []
        try:
            for item in evidence_path.rglob("*"):
                if not item.is_file():
                    continue
                p_norm = "/" + item.relative_to(evidence_path).as_posix().lstrip("/").lower()
                # Si la ruta ya incluye el prefijo del sistema completo, normalizamos también la ruta absoluta
                abs_norm = str(item).replace("\\", "/").lower()
                if self._is_excluded_noise(p_norm) or self._is_excluded_noise(abs_norm):
                    continue

                name_low = item.name.lower()

                # 1. Identificación del sistema
                if p_norm in (
                    "/etc/os-release",
                    "/etc/lsb-release",
                    "/etc/redhat-release",
                    "/etc/hostname",
                    "/etc/timezone",
                ) or abs_norm.endswith((
                    "/etc/os-release",
                    "/etc/lsb-release",
                    "/etc/redhat-release",
                    "/etc/hostname",
                    "/etc/timezone",
                )):
                    rows.extend(self._parse_sys_ident_file(item))
                elif (name_low == "passwd" and ("/etc/" in p_norm or "/private/etc/" in p_norm)) or (name_low == "group" and ("/etc/" in p_norm or "/private/etc/" in p_norm)) or "/etc/sudoers" in p_norm:
                    rows.extend(self._parse_identity_access_file(item, name_low))

                # 2. Logs de autenticación, sistema y USB
                elif self._is_var_log(p_norm, ("auth.log", "secure", "syslog", "messages", "kern.log", "kernel.log", "mail.log", "install.log", "ipfw.log", "opendirectoryd.log")):
                    rows.extend(self._parse_syslog(item))

                # 3. Historial de comandos
                elif name_low in (".bash_history", ".zsh_history", ".sh_history", "bash_history", "zsh_history", "sh_history"):
                    rows.extend(self._parse_shell_history(item))

                # 4. Papelera Linux
                elif item.suffix.lower() == ".trashinfo":
                    rows.extend(self._parse_trashinfo(item))

                # 5. Persistencia real y claves SSH
                elif self._is_real_persistence(p_norm) or "/.config/autostart/" in p_norm:
                    rows.append(
                        {
                            "artifact_type": "linux_persistence",
                            "source_module": self.module_id,
                            "timestamp_utc": _file_mtime_iso(item),
                            "path": str(item),
                            "name": item.name,
                            "summary": f"Persistencia Linux detectada: {item.name}",
                            "raw": {"path": str(item), "report_category": "Persistencia y Configuración"},
                        }
                    )
                elif "/.ssh/" in p_norm and name_low in ("authorized_keys", "known_hosts", "config"):
                    rows.append(
                        {
                            "artifact_type": "linux_ssh",
                            "source_module": self.module_id,
                            "timestamp_utc": _file_mtime_iso(item),
                            "path": str(item),
                            "name": item.name,
                            "user": self._user_from_home(str(item)),
                            "summary": f"Configuración/Clave SSH: {item.name}",
                            "raw": {"path": str(item), "report_category": "Persistencia y Configuración"},
                        }
                    )

                # 6. Instalación de software (dpkg / apt / yum / dnf)
                elif self._is_var_log(p_norm, ("dpkg.log", "history.log", "yum.log", "dnf.log")):
                    rows.extend(self._parse_package_log(item))

                # 7. Documentos y correos de usuario
                elif self._is_user_document(p_norm, item):
                    user = self._user_from_home(str(item))
                    rows.append(
                        {
                            "artifact_type": "user_document",
                            "source_module": self.module_id,
                            "timestamp_utc": _file_mtime_iso(item),
                            "path": str(item),
                            "name": item.name,
                            "user": user,
                            "summary": f"Documento/Correo Linux ({user or 'usuario'}): {item.name}",
                            "raw": {"path": str(item), "report_category": "Documentos y Accesos de Usuario"},
                        }
                    )

            for r in rows:
                r.setdefault("raw", {})
                r["raw"]["report_category"] = classify_artifact(
                    self.module_id,
                    r.get("artifact_type", ""),
                    target_os="linux",
                    raw_source=f"{r.get('path', '')} {r.get('summary', '')}",
                )
            count = insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id)
            finish_module_run(case_db_path, run_id, self.module_id, "completed", count, f"linux_scan {evidence_path}", actor=actor)
            return PluginRunResult(module_id=self.module_id, success=True, records_ingested=count)
        except Exception as exc:
            finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, error_message=str(exc), actor=actor)
            return PluginRunResult(module_id=self.module_id, success=False, error_message=str(exc))

    @staticmethod
    def _is_excluded_noise(p_low: str) -> bool:
        return any(noise in p_low for noise in EXCLUDED_OS_DIRS)

    @staticmethod
    def _is_var_log(p_norm: str, prefixes: tuple[str, ...]) -> bool:
        if "/var/log/" not in p_norm and "/private/var/log/" not in p_norm:
            return False
        fname = p_norm.rsplit("/", 1)[-1]
        return any(fname.startswith(pref) for pref in prefixes)

    @staticmethod
    def _is_real_persistence(p_norm: str) -> bool:
        if any(p_norm.endswith(sfx) for sfx in PERSISTENCE_EXACT_SUFFIXES):
            return True
        return any(pref in p_norm for pref in PERSISTENCE_PATH_PREFIXES)

    @staticmethod
    def _is_user_document(p_norm: str, item: Path) -> bool:
        if item.suffix.lower() in DOC_EXTENSIONS and ("/home/" in p_norm or "/users/" in p_norm or "/root/" in p_norm or any(d in p_norm for d in USER_DOC_DIRS)):
            return True
        if "/.thunderbird/" in p_norm:
            return True
        return False

    @staticmethod
    def _user_from_home(path_str: str) -> str:
        norm = path_str.replace("\\", "/")
        m = re.search(r"/(?:home|users)/([^/]+)/", norm, re.IGNORECASE)
        if m:
            return m.group(1)
        if "/root/" in norm.lower():
            return "root"
        return ""

    def _parse_sys_ident_file(self, path: Path) -> list[dict[str, Any]]:
        content = "\n".join(_read_lines(path)[:40]).strip()
        if not content:
            return []
        return [
            {
                "artifact_type": "system_info",
                "source_module": self.module_id,
                "timestamp_utc": _file_mtime_iso(path),
                "path": str(path),
                "name": path.name,
                "summary": f"Identificación Linux ({path.name}): {content.splitlines()[0][:160]}",
                "raw": {"content": content, "report_category": "Información del Sistema"},
            }
        ]

    def _parse_identity_access_file(self, path: Path, name_low: str) -> list[dict[str, Any]]:
        ts = _file_mtime_iso(path)
        lines = _read_lines(path)
        if name_low == "passwd":
            out: list[dict[str, Any]] = []
            for line in lines:
                parts = line.split(":")
                if len(parts) >= 7 and not parts[6].endswith(("nologin", "false")):
                    out.append(
                        {
                            "artifact_type": "linux_user",
                            "source_module": self.module_id,
                            "timestamp_utc": ts,
                            "path": str(path),
                            "name": parts[0],
                            "user": parts[0],
                            "summary": f"Usuario con shell ({parts[0]}): {parts[6]}",
                            "raw": {"uid": parts[2], "home": parts[5], "shell": parts[6], "report_category": "Información del Sistema"},
                        }
                    )
            return out
        if name_low == "group":
            priv = [l for l in lines if l.startswith(("sudo:", "wheel:", "admin:", "root:"))]
            if not priv:
                return []
            return [
                {
                    "artifact_type": "linux_group",
                    "source_module": self.module_id,
                    "timestamp_utc": ts,
                    "path": str(path),
                    "name": path.name,
                    "summary": f"Grupos privilegiados (/etc/group): {'; '.join(priv[:5])}",
                    "raw": {"groups": priv, "report_category": "Información del Sistema"},
                }
            ]
        # sudoers
        rules = [l.strip() for l in lines if l.strip() and not l.strip().startswith("#")]
        if not rules:
            return []
        return [
            {
                "artifact_type": "linux_sudoers",
                "source_module": self.module_id,
                "timestamp_utc": ts,
                "path": str(path),
                "name": path.name,
                "summary": f"Reglas sudo ({path.name}): {'; '.join(rules[:4])[:180]}",
                "raw": {"rules": rules[:30], "report_category": "Información del Sistema"},
            }
        ]

    def _parse_syslog(self, log_path: Path, max_lines: int = 800) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        fallback_year = _file_mtime_year(log_path)
        usb_keywords = ("usb-storage", "idvendor", "idproduct", "serialnumber", "new high-speed usb", "new full-speed usb", "new superspeed usb")
        auth_keywords = ("ssh", "sudo", "accepted", "failed", "invalid user", "session opened", "authentication", "useradd", "adduser")

        for line in _read_lines(log_path):
            low = line.lower()
            is_usb = any(k in low for k in usb_keywords)
            is_auth = any(k in low for k in auth_keywords)
            if not (is_usb or is_auth):
                continue

            ts = self._extract_iso_or_syslog_ts(line, fallback_year=fallback_year)
            out.append(
                {
                    "artifact_type": "usb_device" if is_usb else "linux_log",
                    "source_module": self.module_id,
                    "timestamp_utc": ts,
                    "path": str(log_path),
                    "name": log_path.name,
                    "summary": line.strip()[:220],
                    "raw": {
                        "line": line.strip(),
                        "report_category": "Dispositivos USB y Registro" if is_usb else "Actividad y Logs Linux",
                    },
                }
            )
            if len(out) >= max_lines:
                break
        return out

    def _parse_shell_history(self, hist_path: Path) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        user = self._user_from_home(str(hist_path))
        file_ts = _file_mtime_iso(hist_path)
        pending_bash_ts: str | None = None

        for idx, raw_line in enumerate(_read_lines(hist_path), start=1):
            line = raw_line.strip()
            if not line:
                continue
            # Bash HISTTIMEFORMAT (#1700000000)
            m_bash = re.match(r"^#(\d{9,11})$", line)
            if m_bash:
                try:
                    pending_bash_ts = datetime.fromtimestamp(int(m_bash.group(1)), tz=timezone.utc).isoformat()
                except Exception:
                    pending_bash_ts = None
                continue
            if line.startswith("#"):
                continue

            # Zsh extended_history (: 1700000000:0;cmd)
            cmd = line
            cmd_ts = pending_bash_ts or file_ts
            pending_bash_ts = None
            m_zsh = re.match(r"^:\s*(\d{9,11}):\d+;(.*)$", line)
            if m_zsh:
                try:
                    cmd_ts = datetime.fromtimestamp(int(m_zsh.group(1)), tz=timezone.utc).isoformat()
                except Exception:
                    pass
                cmd = m_zsh.group(2).strip()

            out.append(
                {
                    "artifact_type": "linux_shell_history",
                    "source_module": self.module_id,
                    "timestamp_utc": cmd_ts,
                    "path": str(hist_path),
                    "name": hist_path.name,
                    "user": user,
                    "summary": f"Comando ({user or 'user'}): {cmd[:180]}",
                    "raw": {"line": idx, "command": cmd, "report_category": "Ejecución de Programas"},
                }
            )
        return out

    def _parse_trashinfo(self, trash_path: Path) -> list[dict[str, Any]]:
        orig_path = ""
        del_date = ""
        for line in _read_lines(trash_path):
            if line.startswith("Path="):
                orig_path = line.split("=", 1)[1].strip()
            elif line.startswith("DeletionDate="):
                del_date = line.split("=", 1)[1].strip()
        ts_val: str | None = None
        if del_date:
            ts_val = del_date if del_date.endswith("Z") else f"{del_date}Z"
        else:
            ts_val = _file_mtime_iso(trash_path)

        user = self._user_from_home(str(trash_path))
        return [
            {
                "artifact_type": "recycle_bin",
                "source_module": self.module_id,
                "timestamp_utc": ts_val,
                "path": orig_path or str(trash_path),
                "name": Path(orig_path).name if orig_path else trash_path.name,
                "user": user,
                "summary": f"Papelera Linux ({user or 'user'}): eliminado {orig_path}",
                "raw": {
                    "trashinfo": str(trash_path),
                    "original_path": orig_path,
                    "deletion_date": del_date,
                    "report_category": "Archivos Eliminados",
                },
            }
        ]

    def _parse_package_log(self, log_path: Path, max_lines: int = 300) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        file_ts = _file_mtime_iso(log_path)
        for line in _read_lines(log_path):
            low = line.lower()
            if any(k in low for k in (" install ", " installed:", "upgrade ", "remove ", "commandline:")):
                ts = self._extract_iso_or_syslog_ts(line, fallback_year=_file_mtime_year(log_path)) or file_ts
                out.append(
                    {
                        "artifact_type": "package_install",
                        "source_module": self.module_id,
                        "timestamp_utc": ts,
                        "path": str(log_path),
                        "name": log_path.name,
                        "summary": f"Software ({log_path.name}): {line.strip()[:180]}",
                        "raw": {"line": line.strip(), "report_category": "Documentos y Accesos de Usuario"},
                    }
                )
                if len(out) >= max_lines:
                    break
        return out

    @staticmethod
    def _extract_iso_or_syslog_ts(line: str, fallback_year: int | None = None) -> str | None:
        # ISO-8601 (e.g. 2024-05-12T10:15:30 or 2024-05-12 10:15:30)
        m_iso = re.match(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})", line)
        if m_iso:
            return f"{m_iso.group(1)}T{m_iso.group(2)}Z"

        # Classic syslog (e.g. "Jul 16 14:22:01")
        m_sys = re.match(r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})", line, re.IGNORECASE)
        if m_sys and fallback_year:
            mon = MONTH_MAP[m_sys.group(1).lower()]
            day = int(m_sys.group(2))
            hms = m_sys.group(3)
            return f"{fallback_year:04d}-{mon:02d}-{day:02d}T{hms}Z"

        return None
