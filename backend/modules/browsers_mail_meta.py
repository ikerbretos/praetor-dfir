"""Módulos de Navegadores (Hindsight, Firefox), Correo (.eml/.mbox/.pst) y Metadatos (ExifTool)."""

import email
import json
import mailbox
import sqlite3
from datetime import datetime, timezone
from email import policy
from pathlib import Path
from typing import Any

from backend.core.database import get_case_db
from backend.modules.base import ForensicPlugin, PluginRunResult, PluginStatus
from backend.modules.common import (
    finish_module_run,
    insert_artifacts_batch,
    run_cli_command,
    start_module_run,
)


class HindsightPlugin(ForensicPlugin):
    report_category = "Navegación Web"
    report_priority = 2
    supported_host_os = ["windows", "linux", "macos"]
    supported_target_os = ["any"]
    module_id = "hindsight"
    name = "Hindsight (Navegadores Chromium)"
    category = "browsers"
    description = "Análisis de historial, descargas y cookies en Chrome, Edge, Brave y Opera."
    executable_name = "hindsight.exe"
    download_url = ""
    github_repo = "RyanDFIR/hindsight"
    install_method = "github"
    pip_package = "pyhindsight"
    asset_pattern = r"^hindsight\.exe$"
    asset_patterns = {
        "windows": r"^hindsight\.exe$",
        "linux_x64": r"hindsight.*linux.*(\.zip|$)",
        "any": r"^hindsight\.exe$",
    }
    version_args = ["--version"]

    def check_availability(self, custom_path: str | None = None) -> PluginStatus:
        try:
            import pyhindsight  # type: ignore  # noqa: F401
            ver = getattr(pyhindsight, "__version__", "") or "pyhindsight (Python)"
            return self._build_status(
                is_available=True,
                resolved_path="pyhindsight",
                version=ver,
                executable_name="pyhindsight",
            )
        except ImportError:
            return super().check_availability(custom_path)

    def run(
        self,
        case_db_path: Path,
        evidence_path: Path,
        output_dir: Path,
        actor: str = "system",
        **kwargs: Any,
    ) -> PluginRunResult:
        import sys
        evidence_id = kwargs.get("evidence_id")
        exe = self.resolve_executable(kwargs.get("custom_path"))
        out_base = output_dir / "hindsight_out"
        out_base.parent.mkdir(parents=True, exist_ok=True)
        if exe:
            cmd = [str(exe), "-i", str(evidence_path), "-o", str(out_base), "-f", "jsonl"]
        else:
            try:
                import pyhindsight  # type: ignore  # noqa: F401
                cmd = [sys.executable, "-m", "pyhindsight", "-i", str(evidence_path), "-o", str(out_base), "-f", "jsonl"]
            except ImportError:
                return PluginRunResult(module_id=self.module_id, success=False, error_message="Hindsight no encontrado.")
        run_id = start_module_run(case_db_path, self.module_id, evidence_id, " ".join(cmd))
        try:
            rc, _out, err, cmd_str = run_cli_command(cmd)
            if rc != 0:
                finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, cmd_str, err[:500], actor=actor)
                return PluginRunResult(module_id=self.module_id, success=False, command=cmd_str, error_message=err[:500])

            jsonl_file = Path(f"{out_base}.jsonl")
            count = self.ingest_jsonl(case_db_path, jsonl_file, evidence_id=evidence_id) if jsonl_file.is_file() else 0
            finish_module_run(case_db_path, run_id, self.module_id, "completed", count, cmd_str, actor=actor)
            return PluginRunResult(module_id=self.module_id, success=True, command=cmd_str, records_ingested=count)
        except Exception as exc:
            finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, error_message=str(exc), actor=actor)
            return PluginRunResult(module_id=self.module_id, success=False, error_message=str(exc))

    @staticmethod
    def _normalize_ts(val: Any) -> str | None:
        if not val:
            return None
        s = str(val).strip()
        if not s or s.lower() in ("none", "null", "0", "0.0"):
            return None
        try:
            # ISO / datetime string
            if "-" in s and (":" in s or "T" in s):
                dt = datetime.fromisoformat(s.replace("Z", "+00:00").replace(" ", "T"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc).isoformat()
            num = float(s)
            if num > 1e16:  # WebKit microseconds since 1601-01-01
                unix_s = (num / 1_000_000) - 11644473600
                return datetime.fromtimestamp(unix_s, tz=timezone.utc).isoformat()
            if num > 1e14:  # Unix microseconds
                return datetime.fromtimestamp(num / 1_000_000, tz=timezone.utc).isoformat()
            if num > 1e11:  # Unix milliseconds
                return datetime.fromtimestamp(num / 1000, tz=timezone.utc).isoformat()
            if num > 0:
                return datetime.fromtimestamp(num, tz=timezone.utc).isoformat()
        except Exception:
            pass
        return None

    @staticmethod
    def ingest_jsonl(case_db_path: Path, jsonl_path: Path, evidence_id: str | None = None) -> int:
        rows: list[dict[str, Any]] = []
        with jsonl_path.open("r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if not line.strip():
                    continue
                obj = json.loads(line)
                url = obj.get("url") or obj.get("target_path") or ""
                raw_ts = obj.get("timestamp") or obj.get("datetime") or obj.get("visit_time") or ""
                ts_iso = HindsightPlugin._normalize_ts(raw_ts)
                rows.append(
                    {
                        "artifact_type": f"browser_{obj.get('type', 'history')}",
                        "source_module": "hindsight",
                        "timestamp_utc": ts_iso,
                        "path": url,
                        "name": obj.get("title") or url[:120],
                        "summary": f"Chromium [{obj.get('type', 'url')}]: {url[:180]}",
                        "raw": {**obj, "report_category": "Navegación Web y Descargas"},
                    }
                )
        return insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id)


class FirefoxPlugin(ForensicPlugin):
    report_category = "Navegación Web"
    report_priority = 2
    supported_host_os = ["windows", "linux", "macos"]
    supported_target_os = ["any"]
    module_id = "firefox_native"
    name = "Firefox Parser (SQLite Nativo)"
    category = "browsers"
    description = "Parser nativo de places.sqlite (historial y descargas de Mozilla Firefox)."
    executable_name = "python"
    download_url = ""
    install_method = "builtin"

    def check_availability(self, custom_path: str | None = None) -> PluginStatus:
        return self._build_status(
            is_available=True,
            resolved_path="nativo",
            version="Python sqlite3",
            executable_name="sqlite3 (nativo)",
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
        run_id = start_module_run(case_db_path, self.module_id, evidence_id, f"parse {evidence_path}")
        try:
            with get_case_db(case_db_path) as conn:
                conn.execute(
                    "DELETE FROM timeline_events WHERE source = ? AND COALESCE(evidence_id, '') = ?",
                    (self.module_id, evidence_id or ""),
                )
                conn.execute(
                    "DELETE FROM artifacts WHERE source_module = ? AND COALESCE(evidence_id, '') = ?",
                    (self.module_id, evidence_id or ""),
                )

            target_names = ("places.sqlite", "cookies.sqlite", "formhistory.sqlite")
            db_files: list[Path] = []
            if evidence_path.is_file() and evidence_path.name.lower() in target_names:
                db_files = [evidence_path]
            elif evidence_path.is_dir():
                for item in evidence_path.rglob("*"):
                    if item.is_file() and item.name.lower() in target_names:
                        db_files.append(item)

            total = 0
            for db_file in db_files:
                nm = db_file.name.lower()
                if nm == "places.sqlite":
                    total += self.ingest_places_sqlite(case_db_path, db_file, evidence_id=evidence_id)
                elif nm == "cookies.sqlite":
                    total += self.ingest_cookies_sqlite(case_db_path, db_file, evidence_id=evidence_id)
                elif nm == "formhistory.sqlite":
                    total += self.ingest_formhistory_sqlite(case_db_path, db_file, evidence_id=evidence_id)

            finish_module_run(case_db_path, run_id, self.module_id, "completed", total, f"firefox_dbs={len(db_files)}", actor=actor)
            return PluginRunResult(module_id=self.module_id, success=True, records_ingested=total)
        except Exception as exc:
            finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, error_message=str(exc), actor=actor)
            return PluginRunResult(module_id=self.module_id, success=False, error_message=str(exc))

    @staticmethod
    def ingest_places_sqlite(case_db_path: Path, places_db: Path, evidence_id: str | None = None) -> int:
        conn = sqlite3.connect(f"file:{places_db}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        rows: list[dict[str, Any]] = []
        try:
            query = """
                SELECT p.url, p.title, v.visit_date
                FROM moz_places p
                LEFT JOIN moz_historyvisits v ON p.id = v.place_id
            """
            for r in conn.execute(query):
                ts = None
                if r["visit_date"]:
                    ts = datetime.fromtimestamp(r["visit_date"] / 1_000_000, tz=timezone.utc).isoformat()
                raw_item = dict(r)
                raw_item["report_category"] = "Navegación Web"
                rows.append(
                    {
                        "artifact_type": "browser_history",
                        "source_module": "firefox_native",
                        "timestamp_utc": ts,
                        "path": r["url"] or "",
                        "name": r["title"] or (r["url"] or "")[:120],
                        "summary": f"Firefox: {r['url']}",
                        "raw": raw_item,
                    }
                )
        finally:
            conn.close()
        return insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id)

    @staticmethod
    def ingest_cookies_sqlite(case_db_path: Path, cookies_db: Path, evidence_id: str | None = None) -> int:
        conn = sqlite3.connect(f"file:{cookies_db}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        rows: list[dict[str, Any]] = []
        try:
            for r in conn.execute("SELECT host, name, path, lastAccessed, creationTime FROM moz_cookies LIMIT 1000"):
                usec = r["lastAccessed"] or r["creationTime"]
                ts = datetime.fromtimestamp(usec / 1_000_000, tz=timezone.utc).isoformat() if usec else None
                rows.append(
                    {
                        "artifact_type": "browser_cookie",
                        "source_module": "firefox_native",
                        "timestamp_utc": ts,
                        "path": f"{r['host']}{r['path'] or ''}",
                        "name": r["name"] or r["host"] or "cookie",
                        "summary": f"Firefox Cookie: {r['host']} ({r['name']})",
                        "raw": {**dict(r), "report_category": "Navegación Web"},
                    }
                )
        except sqlite3.Error:
            pass
        finally:
            conn.close()
        return insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id)

    @staticmethod
    def ingest_formhistory_sqlite(case_db_path: Path, form_db: Path, evidence_id: str | None = None) -> int:
        conn = sqlite3.connect(f"file:{form_db}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        rows: list[dict[str, Any]] = []
        try:
            for r in conn.execute("SELECT fieldname, value, lastUsed, firstUsed FROM moz_formhistory LIMIT 1000"):
                usec = r["lastUsed"] or r["firstUsed"]
                ts = datetime.fromtimestamp(usec / 1_000_000, tz=timezone.utc).isoformat() if usec else None
                rows.append(
                    {
                        "artifact_type": "browser_formhistory",
                        "source_module": "firefox_native",
                        "timestamp_utc": ts,
                        "path": str(form_db),
                        "name": r["fieldname"] or "form",
                        "summary": f"Firefox Form ({r['fieldname']}): {str(r['value'])[:120]}",
                        "raw": {**dict(r), "report_category": "Navegación Web"},
                    }
                )
        except sqlite3.Error:
            pass
        finally:
            conn.close()
        return insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id)


class EmailParserPlugin(ForensicPlugin):
    report_category = "Correo y Comunicaciones"
    report_priority = 2
    supported_host_os = ["windows", "linux", "macos"]
    supported_target_os = ["any"]
    module_id = "email_parser"
    name = "Análisis de Correo (.eml/.mbox/.pst/.ost)"
    category = "email"
    description = "Parser nativo de .pst/.ost (pypff), .msg (extract-msg), .eml/.mbox/.emlx/.olm."
    executable_name = "readpst"
    download_url = ""
    install_method = "builtin"

    def check_availability(self, custom_path: str | None = None, detect_version: bool = False) -> PluginStatus:
        base = super().check_availability(custom_path, detect_version=detect_version)
        if not base.is_available:
            import importlib.util
            has_pypff = importlib.util.find_spec("pypff") is not None
            base.is_available = True
            base.resolved_path = "nativo (pypff + Python)" if has_pypff else "nativo (.eml/.mbox)"
            base.version = "Nativo Python (.eml/.mbox/.pst/.ost vía pypff)" if has_pypff else "Nativo Python (.eml/.mbox); readpst opcional para .pst"
        return base

    def run(
        self,
        case_db_path: Path,
        evidence_path: Path,
        output_dir: Path,
        actor: str = "system",
        **kwargs: Any,
    ) -> PluginRunResult:
        evidence_id = kwargs.get("evidence_id")
        progress_cb = kwargs.get("progress_cb")
        run_id = start_module_run(case_db_path, self.module_id, evidence_id, f"email {evidence_path}")
        try:
            from backend.modules.email_forensics import scan_emails_with_stats, scan_and_parse_emails

            with get_case_db(case_db_path) as conn:
                conn.execute(
                    "DELETE FROM timeline_events WHERE source = ? AND COALESCE(evidence_id, '') = ?",
                    (self.module_id, evidence_id or ""),
                )
                conn.execute(
                    "DELETE FROM artifacts WHERE source_module = ? AND COALESCE(evidence_id, '') = ?",
                    (self.module_id, evidence_id or ""),
                )

            attach_dir = case_db_path.parent / "artifacts" / "email_attachments"
            rows, estats = scan_emails_with_stats(evidence_path, attach_dir, progress_cb=progress_cb)

            # Fallback readpst explícito si pypff no extrajo correos de PST/OST y hay ruta custom configurada
            has_pst_rows = any(r.get("raw", {}).get("detected_format") == "pst_ost" for r in rows)
            if estats["pst"] > 0 and not has_pst_rows:
                targets = [evidence_path] if evidence_path.is_file() else list(evidence_path.rglob("*.pst")) + list(evidence_path.rglob("*.ost"))
                for f in targets:
                    if f.is_file() and f.suffix.lower() in (".pst", ".ost"):
                        exe = self.resolve_executable(kwargs.get("custom_path"))
                        if exe:
                            pst_out = output_dir / f"pst_{f.stem}"
                            pst_out.mkdir(parents=True, exist_ok=True)
                            run_cli_command([str(exe), "-e", "-o", str(pst_out), str(f)])
                            rows.extend(scan_and_parse_emails(pst_out, attach_dir))

            count = insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id)
            cand_total = estats["mbox"] + estats["emlx"] + estats["eml"] + estats["msg"] + estats["pst"]
            per_user = estats.get("per_user") or {}
            user_parts = [
                f"Usuario {u}: {', '.join(f'{c} ({n} correos)' for c, n in cd.items())}" if cd else f"Usuario {u}: sin buzones locales"
                for u, cd in sorted(per_user.items())
            ]
            stats_cmd = f"email_parser: {cand_total} candidatos, {count} correos insertados" + (f" | {' | '.join(user_parts)}" if user_parts else "")
            finish_module_run(case_db_path, run_id, self.module_id, "completed", count, stats_cmd, actor=actor)
            return PluginRunResult(module_id=self.module_id, success=True, records_ingested=count)
        except Exception as exc:
            finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, error_message=str(exc), actor=actor)
            return PluginRunResult(module_id=self.module_id, success=False, error_message=str(exc))

    @staticmethod
    def parse_eml(eml_path: Path) -> dict[str, Any]:
        msg = email.message_from_bytes(eml_path.read_bytes(), policy=policy.default)
        subject = str(msg.get("Subject", "(Sin asunto)"))
        sender = str(msg.get("From", ""))
        recipient = str(msg.get("To", ""))
        date_hdr = str(msg.get("Date", ""))
        return {
            "artifact_type": "email_message",
            "source_module": "email_parser",
            "timestamp_utc": date_hdr,
            "path": str(eml_path),
            "name": subject,
            "user": sender,
            "summary": f"Email de {sender} para {recipient}: {subject}",
            "raw": {"from": sender, "to": recipient, "subject": subject, "date": date_hdr},
        }

    @staticmethod
    def parse_mbox(mbox_path: Path) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        mb = mailbox.mbox(str(mbox_path))
        for msg in mb:
            subject = str(msg.get("Subject", "(Sin asunto)"))
            sender = str(msg.get("From", ""))
            recipient = str(msg.get("To", ""))
            date_hdr = str(msg.get("Date", ""))
            rows.append(
                {
                    "artifact_type": "email_message",
                    "source_module": "email_parser",
                    "timestamp_utc": date_hdr,
                    "path": str(mbox_path),
                    "name": subject,
                    "user": sender,
                    "summary": f"Email (mbox) de {sender}: {subject}",
                    "raw": {"from": sender, "to": recipient, "subject": subject, "date": date_hdr},
                }
            )
        return rows


class ExifToolPlugin(ForensicPlugin):
    report_category = "Metadatos y Documentos"
    report_priority = 2
    supported_host_os = ["windows", "linux", "macos"]
    supported_target_os = ["any"]
    module_id = "exiftool"
    name = "ExifTool (Metadatos)"
    category = "metadata"
    description = "Extracción masiva de metadatos de documentos Office, PDF e imágenes."
    executable_name = "exiftool.exe"
    download_url = ""
    github_repo = "exiftool/exiftool"
    install_method = "direct_url"
    direct_url = "https://exiftool.org/exiftool-{version}_64.zip"
    asset_pattern = r"exiftool-.*_64\.zip$"
    asset_patterns = {
        "windows_x64": r"exiftool-.*_64\.zip$",
        "windows_x86": r"exiftool-.*_32\.zip$",
        "linux": r"Image-ExifTool-.*\.tar\.gz$",
        "macos": r"ExifTool-.*\.dmg$",
        "any": r"exiftool-.*_64\.zip$",
    }
    version_args = ["-ver"]

    def run(
        self,
        case_db_path: Path,
        evidence_path: Path,
        output_dir: Path,
        actor: str = "system",
        **kwargs: Any,
    ) -> PluginRunResult:
        evidence_id = kwargs.get("evidence_id")
        exe = self.resolve_executable(kwargs.get("custom_path"))
        if not exe:
            return PluginRunResult(module_id=self.module_id, success=False, error_message="ExifTool no encontrado.")

        cmd = [str(exe), "-j", "-r", str(evidence_path)]
        run_id = start_module_run(case_db_path, self.module_id, evidence_id, " ".join(cmd))
        try:
            rc, out, err, cmd_str = run_cli_command(cmd)
            if rc != 0 and not out.strip():
                finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, cmd_str, err[:500], actor=actor)
                return PluginRunResult(module_id=self.module_id, success=False, command=cmd_str, error_message=err[:500])

            count = self.ingest_json_text(case_db_path, out, evidence_id=evidence_id)
            finish_module_run(case_db_path, run_id, self.module_id, "completed", count, cmd_str, actor=actor)
            return PluginRunResult(module_id=self.module_id, success=True, command=cmd_str, records_ingested=count)
        except Exception as exc:
            finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, error_message=str(exc), actor=actor)
            return PluginRunResult(module_id=self.module_id, success=False, error_message=str(exc))

    @staticmethod
    def ingest_json_text(case_db_path: Path, json_text: str, evidence_id: str | None = None) -> int:
        data = json.loads(json_text)
        if not isinstance(data, list):
            return 0
        rows: list[dict[str, Any]] = []
        for item in data:
            src = item.get("SourceFile", "")
            author = item.get("Author") or item.get("Creator") or ""
            ts = item.get("CreateDate") or item.get("ModifyDate") or item.get("FileModifyDate") or ""
            rows.append(
                {
                    "artifact_type": "file_metadata",
                    "source_module": "exiftool",
                    "timestamp_utc": str(ts),
                    "path": src,
                    "name": Path(src).name if src else "metadata",
                    "user": str(author),
                    "summary": f"Metadatos {Path(src).name} (Autor: {author or 'N/A'})",
                    "raw": item,
                }
            )
        return insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id)


