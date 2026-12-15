"""Local SQLite cache for LLM-triaged security findings."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from pydantic import ValidationError

from security_agent.models import LLMAnalysisPayload

CACHE_SCHEMA_VERSION = "2"

_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS llm_cache (
    cache_key TEXT PRIMARY KEY,
    model TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
)
"""


def get_cache_db_path() -> Path | None:
    """Return `Path.home() / '.security-agent' / 'cache.db'`, or None if home is unavailable."""
    try:
        return Path.home() / ".security-agent" / "cache.db"
    except RuntimeError:
        return None


def compute_cache_key(
    normalized_findings_payload: str,
    llm_model: str,
    scan_type: str = "",
    schema_version: str = CACHE_SCHEMA_VERSION,
) -> str:
    """Compute a deterministic SHA-256 key from schema version, scan type, model, and findings."""
    material = json.dumps(
        {
            "schema_version": schema_version,
            "scan_type": scan_type,
            "model": llm_model,
            "payload": normalized_findings_payload,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def _delete_corrupt_entry(target_db: Path, cache_key: str) -> None:
    """Best-effort removal of corrupt or schema-incompatible cache entries."""
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(str(target_db), timeout=5.0)
        conn.execute("DELETE FROM llm_cache WHERE cache_key = ?", (cache_key,))
        conn.commit()
    except (sqlite3.Error, OSError):
        return
    finally:
        if conn is not None:
            conn.close()


def get_cached_payload(
    cache_key: str,
    db_path: Path | None = None,
) -> LLMAnalysisPayload | None:
    """Look up a previously cached `LLMAnalysisPayload` by `cache_key`."""
    target_db = db_path if db_path is not None else get_cache_db_path()
    if target_db is None or not target_db.is_file():
        return None

    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(str(target_db), timeout=5.0)
        conn.execute(_CREATE_TABLE_SQL)
        row = conn.execute(
            "SELECT payload_json FROM llm_cache WHERE cache_key = ?",
            (cache_key,),
        ).fetchone()
    except (sqlite3.Error, OSError):
        return None
    finally:
        if conn is not None:
            conn.close()

    if not row or not isinstance(row[0], str):
        return None

    try:
        return LLMAnalysisPayload.model_validate_json(row[0])
    except (ValidationError, ValueError):
        _delete_corrupt_entry(target_db, cache_key)
        return None


def store_cached_payload(
    cache_key: str,
    model: str,
    payload: LLMAnalysisPayload,
    db_path: Path | None = None,
) -> None:
    """Persist a validated `LLMAnalysisPayload` into the local SQLite cache."""
    target_db = db_path if db_path is not None else get_cache_db_path()
    if target_db is None:
        return

    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    payload_json = payload.model_dump_json()

    conn: sqlite3.Connection | None = None
    try:
        target_db.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            os.chmod(target_db.parent, 0o700)

        conn = sqlite3.connect(str(target_db), timeout=5.0)
        conn.execute(_CREATE_TABLE_SQL)
        conn.execute(
            """
            INSERT OR REPLACE INTO llm_cache (cache_key, model, payload_json, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (cache_key, model, payload_json, created_at),
        )
        conn.commit()
        if os.name != "nt" and target_db.is_file():
            os.chmod(target_db, 0o600)
    except (sqlite3.Error, OSError):
        return
    finally:
        if conn is not None:
            conn.close()
