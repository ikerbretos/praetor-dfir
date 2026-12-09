"""Utilidades compartidas para ejecución CLI, parseo CSV/JSON e ingesta masiva en SQLite."""

import csv
import json
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, Callable

from backend.core.artifact_registry import artifact_registry, extract_tag_from_summary
from backend.core.audit import log_audit_event, utc_now_iso
from backend.core.database import ensure_case_schema_migrations, get_case_db


def hidden_subprocess_kwargs() -> dict[str, Any]:
    """Devuelve kwargs para ocultar ventanas CMD en Windows y desactivar stdin."""
    kwargs: dict[str, Any] = {"stdin": subprocess.DEVNULL}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    return kwargs


def run_cli_command(cmd: list[str], cwd: Path | None = None, timeout: int = 1800) -> tuple[int, str, str, str]:
    """Ejecuta un comando CLI y devuelve (returncode, stdout, stderr, command_str)."""
    cmd_str = " ".join(f'"{c}"' if " " in str(c) else str(c) for c in cmd)
    proc = subprocess.run(
        [str(c) for c in cmd],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=timeout,
        **hidden_subprocess_kwargs(),
    )
    return proc.returncode, proc.stdout or "", proc.stderr or "", cmd_str


def insert_artifacts_batch(
    case_db_path: Path,
    rows: list[dict[str, Any]],
    evidence_id: str | None = None,
    add_to_timeline: bool = True,
) -> int:
    """Inserta un lote de artefactos normalizados en artifacts (y timeline_events si tienen timestamp)."""
    if not rows:
        return 0

    with get_case_db(case_db_path) as conn:
        ensure_case_schema_migrations(conn)
        meta_row = conn.execute("SELECT value FROM case_metadata WHERE key = 'target_os'").fetchone()
        case_os = (meta_row["value"] if meta_row else "unknown") or "unknown"

        artifact_tuples: list[tuple[Any, ...]] = []
        for r in rows:
            src_mod = r.get("source_module", "unknown")
            src_tag = r.get("source_tag") or extract_tag_from_summary(r.get("summary", "")) or (r.get("name") if src_mod == "recmd" and r.get("name") else "") or r.get("artifact_type", "")
            row_os = r.get("os_family") or case_os
            spec = artifact_registry.resolve(source_module=src_mod, source_tag=src_tag, os_family=row_os)

            raw_obj = dict(r.get("raw") or {})
            raw_obj["artifact_id"] = spec.artifact_id
            if spec.artifact_id != "cross_system_generic":
                raw_obj["report_category"] = spec.category
                raw_obj["sub_artifact"] = spec.artifact_type
            elif "report_category" not in raw_obj:
                from backend.modules.registry import plugin_registry
                plug = plugin_registry.get(src_mod)
                if plug and getattr(plug, "report_category", ""):
                    raw_obj["report_category"] = plug.report_category

            artifact_tuples.append(
                (
                    evidence_id or r.get("evidence_id"),
                    r.get("artifact_type", "generic"),
                    src_mod,
                    r.get("timestamp_utc") or "",
                    r.get("path", ""),
                    r.get("name", ""),
                    r.get("user", ""),
                    r.get("host", ""),
                    r.get("summary", ""),
                    r.get("severity", "info"),
                    json.dumps(raw_obj, ensure_ascii=False),
                    spec.artifact_id,
                    spec.os_family if spec.os_family != "cross" else row_os,
                )
            )

        conn.executemany(
            """
            INSERT INTO artifacts (
                evidence_id, artifact_type, source_module, timestamp_utc,
                path, name, user, host, summary, severity, raw_json,
                artifact_id, os_family
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            artifact_tuples,
        )

        if add_to_timeline:
            timeline_tuples = [
                (
                    evidence_id or r.get("evidence_id"),
                    r["timestamp_utc"],
                    r.get("source_module", "unknown"),
                    r.get("artifact_type", "generic"),
                    r.get("summary") or r.get("name") or r.get("path") or "Evento forense",
                    json.dumps(r.get("raw", {}), ensure_ascii=False),
                )
                for r in rows
                if r.get("timestamp_utc")
            ]
            if timeline_tuples:
                conn.executemany(
                    """
                    INSERT INTO timeline_events (
                        evidence_id, timestamp_utc, source, event_type, description, raw_json
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    timeline_tuples,
                )

    return len(artifact_tuples)


def insert_alerts_batch(
    case_db_path: Path,
    alerts: list[dict[str, Any]],
    evidence_id: str | None = None,
) -> int:
    """Inserta un lote de alertas en la tabla alerts del caso."""
    if not alerts:
        return 0

    tuples = [
        (
            evidence_id or a.get("evidence_id"),
            a.get("severity", "medium"),
            a.get("rule_name", "unknown_rule"),
            a.get("category", "detection"),
            a.get("title", "Alerta forense"),
            a.get("description", ""),
            a.get("timestamp_utc") or utc_now_iso(),
            json.dumps(a.get("raw", {}), ensure_ascii=False),
        )
        for a in alerts
    ]

    with get_case_db(case_db_path) as conn:
        conn.executemany(
            """
            INSERT INTO alerts (
                evidence_id, severity, rule_name, category, title, description, timestamp_utc, raw_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            tuples,
        )
    return len(tuples)


def parse_csv_rows(
    csv_path: Path,
    mapper: Callable[[dict[str, str]], dict[str, Any] | None],
) -> list[dict[str, Any]]:
    """Lee un archivo CSV tolerando UTF-8-SIG y Latin-1, aplicando un mapper por fila."""
    results: list[dict[str, Any]] = []
    for enc in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            with csv_path.open("r", encoding=enc, errors="replace", newline="") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    mapped = mapper(row)
                    if mapped is not None:
                        results.append(mapped)
            return results
        except UnicodeDecodeError:
            results.clear()
            continue
    return results


def start_module_run(
    case_db_path: Path,
    module_id: str,
    evidence_id: str | None = None,
    command: str = "",
) -> str:
    """Registra el inicio de ejecución de un módulo en module_runs."""
    run_id = str(uuid.uuid4())[:10]
    with get_case_db(case_db_path) as conn:
        conn.execute(
            """
            INSERT INTO module_runs (run_id, module_id, evidence_id, status, command, started_at_utc)
            VALUES (?, ?, ?, 'running', ?, ?)
            """,
            (run_id, module_id, evidence_id, command, utc_now_iso()),
        )
    return run_id


def finish_module_run(
    case_db_path: Path,
    run_id: str,
    module_id: str,
    status: str,
    records_ingested: int = 0,
    command: str = "",
    error_message: str = "",
    actor: str = "system",
) -> None:
    """Actualiza module_runs y registra el evento en audit_log."""
    with get_case_db(case_db_path) as conn:
        conn.execute(
            """
            UPDATE module_runs
            SET status = ?, finished_at_utc = ?, records_ingested = ?, command = ?, error_message = ?
            WHERE run_id = ?
            """,
            (status, utc_now_iso(), records_ingested, command, error_message, run_id),
        )
    log_audit_event(
        case_db_path=case_db_path,
        actor=actor,
        action=f"module_{status}",
        module=module_id,
        command=command,
        details={"run_id": run_id, "records_ingested": records_ingested, "error": error_message},
        status="ok" if status == "completed" else ("skipped" if status == "skipped" else "error"),
    )
