"""Caché ligera en memoria invalidada automáticamente por (mtime_ns, size) de SQLite."""

from __future__ import annotations

from pathlib import Path
import threading
from typing import Any, Callable

_LOCK = threading.Lock()
_CACHE: dict[tuple[str, str], tuple[tuple[int, int], Any]] = {}


def _db_signature(db_path: Path) -> tuple[int, int]:
    try:
        st = db_path.stat()
        wal = Path(str(db_path) + "-wal")
        wal_sig = wal.stat().st_mtime_ns if wal.exists() else 0
        return (st.st_mtime_ns ^ wal_sig, st.st_size)
    except Exception:
        return (0, 0)


def cached_by_db(namespace: str, db_path: Path, cache_key: str, loader: Callable[[], Any]) -> Any:
    sig = _db_signature(db_path)
    full_key = (namespace, f"{db_path}:{cache_key}")
    with _LOCK:
        entry = _CACHE.get(full_key)
        if entry is not None and entry[0] == sig:
            return entry[1]
    val = loader()
    with _LOCK:
        _CACHE[full_key] = (sig, val)
    return val
