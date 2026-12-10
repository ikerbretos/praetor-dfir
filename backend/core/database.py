"""Gestión de bases de datos SQLite (registro global y bases de datos por caso)."""

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from backend.core.config import settings


GLOBAL_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    case_number TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT DEFAULT '',
    requester TEXT DEFAULT '',
    examiner TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    db_path TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_configs (
    tool_id TEXT PRIMARY KEY,
    executable_path TEXT DEFAULT '',
    is_enabled INTEGER NOT NULL DEFAULT 1,
    last_checked_utc TEXT,
    detected_version TEXT DEFAULT '',
    is_available INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS examiner_profile (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    full_name TEXT DEFAULT '',
    collegiate_number TEXT DEFAULT '',
    qualification TEXT DEFAULT '',
    company TEXT DEFAULT '',
    city TEXT DEFAULT '',
    email TEXT DEFAULT '',
    updated_at_utc TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at_utc TEXT DEFAULT ''
);
"""


CASE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS case_metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidences (
    evidence_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    source_path TEXT NOT NULL,
    evidence_type TEXT NOT NULL,
    size_bytes INTEGER DEFAULT 0,
    md5 TEXT DEFAULT '',
    sha256 TEXT DEFAULT '',
    sha512 TEXT DEFAULT '',
    integrity_status TEXT NOT NULL DEFAULT 'pending',
    acquired_at_utc TEXT NOT NULL,
    notes TEXT DEFAULT '',
    os_profile_json TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    module TEXT NOT NULL DEFAULT 'system',
    command TEXT DEFAULT '',
    details_json TEXT DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'ok',
    prev_hash TEXT DEFAULT '',
    entry_hash TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT,
    artifact_type TEXT NOT NULL,
    source_module TEXT NOT NULL,
    timestamp_utc TEXT,
    path TEXT DEFAULT '',
    name TEXT DEFAULT '',
    user TEXT DEFAULT '',
    host TEXT DEFAULT '',
    summary TEXT DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'info',
    raw_json TEXT NOT NULL DEFAULT '{}',
    artifact_id TEXT DEFAULT '',
    os_family TEXT DEFAULT '',
    FOREIGN KEY (evidence_id) REFERENCES evidences(evidence_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_artifacts_evidence_os ON artifacts(evidence_id, os_family);
CREATE INDEX IF NOT EXISTS idx_artifacts_evidence_ts ON artifacts(evidence_id, timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS idx_artifacts_source_type ON artifacts(source_module, artifact_type);
CREATE INDEX IF NOT EXISTS idx_artifacts_timestamp ON artifacts(timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS idx_artifacts_user ON artifacts(user);
CREATE INDEX IF NOT EXISTS idx_artifacts_severity ON artifacts(severity);

CREATE TABLE IF NOT EXISTS timeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT,
    timestamp_utc TEXT NOT NULL,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    description TEXT NOT NULL,
    artifact_id INTEGER,
    raw_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (evidence_id) REFERENCES evidences(evidence_id) ON DELETE SET NULL,
    FOREIGN KEY (artifact_id) REFERENCES artifacts(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_timeline_ts ON timeline_events(timestamp_utc);
CREATE INDEX IF NOT EXISTS idx_timeline_source ON timeline_events(source);

CREATE VIRTUAL TABLE IF NOT EXISTS artifacts_fts USING fts5(
    artifact_type, source_module, path, name, user, host, summary,
    content='artifacts', content_rowid='id'
);

CREATE TRIGGER IF NOT EXISTS artifacts_ai AFTER INSERT ON artifacts BEGIN
    INSERT INTO artifacts_fts(rowid, artifact_type, source_module, path, name, user, host, summary)
    VALUES (new.id, new.artifact_type, new.source_module, new.path, new.name, new.user, new.host, new.summary);
END;

CREATE TRIGGER IF NOT EXISTS artifacts_ad AFTER DELETE ON artifacts BEGIN
    INSERT INTO artifacts_fts(artifacts_fts, rowid, artifact_type, source_module, path, name, user, host, summary)
    VALUES ('delete', old.id, old.artifact_type, old.source_module, old.path, old.name, old.user, old.host, old.summary);
END;

CREATE TRIGGER IF NOT EXISTS artifacts_au AFTER UPDATE ON artifacts BEGIN
    INSERT INTO artifacts_fts(artifacts_fts, rowid, artifact_type, source_module, path, name, user, host, summary)
    VALUES ('delete', old.id, old.artifact_type, old.source_module, old.path, old.name, old.user, old.host, old.summary);
    INSERT INTO artifacts_fts(rowid, artifact_type, source_module, path, name, user, host, summary)
    VALUES (new.id, new.artifact_type, new.source_module, new.path, new.name, new.user, new.host, new.summary);
END;

CREATE VIRTUAL TABLE IF NOT EXISTS timeline_fts USING fts5(
    source, event_type, description,
    content='timeline_events', content_rowid='id'
);

CREATE TRIGGER IF NOT EXISTS timeline_ai AFTER INSERT ON timeline_events BEGIN
    INSERT INTO timeline_fts(rowid, source, event_type, description)
    VALUES (new.id, new.source, new.event_type, new.description);
END;

CREATE TRIGGER IF NOT EXISTS timeline_ad AFTER DELETE ON timeline_events BEGIN
    INSERT INTO timeline_fts(timeline_fts, rowid, source, event_type, description)
    VALUES ('delete', old.id, old.source, old.event_type, old.description);
END;

CREATE TRIGGER IF NOT EXISTS timeline_au AFTER UPDATE ON timeline_events BEGIN
    INSERT INTO timeline_fts(timeline_fts, rowid, source, event_type, description)
    VALUES ('delete', old.id, old.source, old.event_type, old.description);
    INSERT INTO timeline_fts(rowid, source, event_type, description)
    VALUES (new.id, new.source, new.event_type, new.description);
END;

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT,
    severity TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    raw_json TEXT NOT NULL DEFAULT '{}',
    acknowledged INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (evidence_id) REFERENCES evidences(evidence_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);

CREATE TABLE IF NOT EXISTS bookmarks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    title TEXT NOT NULL,
    notes TEXT DEFAULT '',
    tags TEXT DEFAULT '',
    examiner TEXT NOT NULL,
    created_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS module_runs (
    run_id TEXT PRIMARY KEY,
    module_id TEXT NOT NULL,
    evidence_id TEXT,
    status TEXT NOT NULL,
    command TEXT DEFAULT '',
    started_at_utc TEXT NOT NULL,
    finished_at_utc TEXT,
    records_ingested INTEGER NOT NULL DEFAULT 0,
    error_message TEXT DEFAULT '',
    FOREIGN KEY (evidence_id) REFERENCES evidences(evidence_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS timestamps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_type TEXT NOT NULL,
    target_name TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    tsa_url TEXT NOT NULL,
    tsr_path TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'granted'
);
"""


def _connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA cache_size = -64000;")
    conn.execute("PRAGMA temp_store = MEMORY;")
    conn.execute("PRAGMA mmap_size = 268435456;")
    conn.execute("PRAGMA busy_timeout = 15000;")
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


@contextmanager
def get_global_db(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    """Context manager para la base de datos global de registro."""
    conn = _connect(db_path or settings.global_db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@contextmanager
def get_case_db(case_db_path: Path) -> Iterator[sqlite3.Connection]:
    """Context manager para la base de datos de un caso concreto."""
    conn = _connect(case_db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_global_db(db_path: Path | None = None) -> None:
    """Inicializa el esquema de la base de datos global."""
    with get_global_db(db_path) as conn:
        conn.executescript(GLOBAL_SCHEMA_SQL)


def ensure_case_schema_migrations(conn: sqlite3.Connection) -> None:
    """Migración no destructiva para columnas extendidas de análisis en bases de datos existentes."""
    ev_cols = {r[1] for r in conn.execute("PRAGMA table_info(evidences)").fetchall()}
    if ev_cols and "os_profile_json" not in ev_cols:
        conn.execute("ALTER TABLE evidences ADD COLUMN os_profile_json TEXT DEFAULT '{}'")
    art_cols = {r[1] for r in conn.execute("PRAGMA table_info(artifacts)").fetchall()}
    if art_cols:
        if "artifact_id" not in art_cols:
            conn.execute("ALTER TABLE artifacts ADD COLUMN artifact_id TEXT DEFAULT ''")
        if "os_family" not in art_cols:
            conn.execute("ALTER TABLE artifacts ADD COLUMN os_family TEXT DEFAULT ''")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_artifacts_evidence_os ON artifacts(evidence_id, os_family)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_artifacts_evidence_ts ON artifacts(evidence_id, timestamp_utc DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_artifacts_source_type ON artifacts(source_module, artifact_type)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_artifacts_timestamp ON artifacts(timestamp_utc DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_artifacts_user ON artifacts(user)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_artifacts_severity ON artifacts(severity)")

    # Migración segura de audit_log (prev_hash, entry_hash) y tabla timestamps
    audit_cols = {r[1] for r in conn.execute("PRAGMA table_info(audit_log)").fetchall()}
    if audit_cols:
        if "prev_hash" not in audit_cols:
            conn.execute("ALTER TABLE audit_log ADD COLUMN prev_hash TEXT DEFAULT ''")
        if "entry_hash" not in audit_cols:
            conn.execute("ALTER TABLE audit_log ADD COLUMN entry_hash TEXT DEFAULT ''")

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS timestamps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_type TEXT NOT NULL,
            target_name TEXT NOT NULL,
            sha256_hash TEXT NOT NULL,
            tsa_url TEXT NOT NULL,
            tsr_path TEXT NOT NULL,
            timestamp_utc TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'granted'
        )
        """
    )

    # Triggers FTS5 completos (DELETE / UPDATE) en casos existentes
    conn.executescript(
        """
        CREATE TRIGGER IF NOT EXISTS artifacts_ad AFTER DELETE ON artifacts BEGIN
            INSERT INTO artifacts_fts(artifacts_fts, rowid, artifact_type, source_module, path, name, user, host, summary)
            VALUES ('delete', old.id, old.artifact_type, old.source_module, old.path, old.name, old.user, old.host, old.summary);
        END;
        CREATE TRIGGER IF NOT EXISTS artifacts_au AFTER UPDATE ON artifacts BEGIN
            INSERT INTO artifacts_fts(artifacts_fts, rowid, artifact_type, source_module, path, name, user, host, summary)
            VALUES ('delete', old.id, old.artifact_type, old.source_module, old.path, old.name, old.user, old.host, old.summary);
            INSERT INTO artifacts_fts(rowid, artifact_type, source_module, path, name, user, host, summary)
            VALUES (new.id, new.artifact_type, new.source_module, new.path, new.name, new.user, new.host, new.summary);
        END;
        CREATE TRIGGER IF NOT EXISTS timeline_ad AFTER DELETE ON timeline_events BEGIN
            INSERT INTO timeline_fts(timeline_fts, rowid, source, event_type, description)
            VALUES ('delete', old.id, old.source, old.event_type, old.description);
        END;
        CREATE TRIGGER IF NOT EXISTS timeline_au AFTER UPDATE ON timeline_events BEGIN
            INSERT INTO timeline_fts(timeline_fts, rowid, source, event_type, description)
            VALUES ('delete', old.id, old.source, old.event_type, old.description);
            INSERT INTO timeline_fts(rowid, source, event_type, description)
            VALUES (new.id, new.source, new.event_type, new.description);
        END;
        """
    )

    # Reconstrucción automática si se detecta desincronización FTS5 (docsize vs tabla principal)
    try:
        art_cnt = conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]
        art_docsize = conn.execute("SELECT COUNT(*) FROM artifacts_fts_docsize").fetchone()[0]
        if art_cnt != art_docsize:
            conn.execute("INSERT INTO artifacts_fts(artifacts_fts) VALUES('rebuild')")
    except sqlite3.Error:
        pass
    try:
        tl_cnt = conn.execute("SELECT COUNT(*) FROM timeline_events").fetchone()[0]
        tl_docsize = conn.execute("SELECT COUNT(*) FROM timeline_fts_docsize").fetchone()[0]
        if tl_cnt != tl_docsize:
            conn.execute("INSERT INTO timeline_fts(timeline_fts) VALUES('rebuild')")
    except sqlite3.Error:
        pass


def rebuild_fts_indexes(case_db_path: Path) -> dict[str, int]:
    """Reconstruye explícitamente los índices FTS5 de artefactos y línea de tiempo."""
    with get_case_db(case_db_path) as conn:
        conn.execute("INSERT INTO artifacts_fts(artifacts_fts) VALUES('rebuild')")
        conn.execute("INSERT INTO timeline_fts(timeline_fts) VALUES('rebuild')")
        art_cnt = int(conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0])
        tl_cnt = int(conn.execute("SELECT COUNT(*) FROM timeline_events").fetchone()[0])
    return {"artifacts_indexed": art_cnt, "timeline_indexed": tl_cnt}


def init_case_db(case_db_path: Path) -> None:
    """Inicializa el esquema completo de una base de datos de caso."""
    with get_case_db(case_db_path) as conn:
        conn.executescript(CASE_SCHEMA_SQL)
        ensure_case_schema_migrations(conn)
