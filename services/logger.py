"""
services/logger.py
SQLite-backed sanitisation event logger.

Events are stored locally and never sent anywhere.
Query text is stored as SHA-256 (not raw) for privacy.
"""

import hashlib
import json
import logging
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from config import LOG_DB_PATH

log = logging.getLogger(__name__)

_lock = threading.Lock()
_conn: sqlite3.Connection | None = None


# ── Schema ────────────────────────────────────────────────────────────────────

_CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS sanitization_log (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp     TEXT    NOT NULL,
    event_type    TEXT    NOT NULL,     -- 'ingest' | 'query'
    layer         TEXT    NOT NULL,     -- 'L1_regex' | 'L2_file' | 'L3_ollama' | 'L4_schema' | 'L5_rate' | 'GATEWAY'
    label         TEXT    NOT NULL,     -- 'SAFE' | 'INJECTION' | 'MANIPULATION' | 'MALICIOUS' | 'BLOCKED'
    reason        TEXT,
    sha256        TEXT,                 -- file hash (if ingest)
    input_hash    TEXT,                 -- SHA-256 of query (never raw text)
    extra         TEXT                  -- JSON blob for extra data
);
"""

_CREATE_INDEX = """
CREATE INDEX IF NOT EXISTS idx_log_timestamp ON sanitization_log(timestamp);
"""


# ── Connection management ─────────────────────────────────────────────────────

def _get_conn() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        db_path = Path(LOG_DB_PATH)
        db_path.parent.mkdir(parents=True, exist_ok=True)
        _conn = sqlite3.connect(str(db_path), check_same_thread=False)
        _conn.execute("PRAGMA journal_mode=WAL;")
        _conn.execute(_CREATE_TABLE)
        _conn.execute(_CREATE_INDEX)
        _conn.commit()
    return _conn


def _text_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ── Public API ────────────────────────────────────────────────────────────────

def log_event(
    event_type: Literal["ingest", "query"],
    layer: str,
    label: str,
    reason: str,
    text: str = "",
    sha256: str = "",
    extra: dict[str, Any] | None = None,
) -> None:
    """Insert one log row. Thread-safe."""
    conn = _get_conn()
    now = datetime.now(timezone.utc).isoformat()
    input_hash = _text_hash(text) if text else ""
    extra_json = json.dumps(extra) if extra else None

    with _lock:
        try:
            conn.execute(
                """
                INSERT INTO sanitization_log
                    (timestamp, event_type, layer, label, reason, sha256, input_hash, extra)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (now, event_type, layer, label, reason, sha256, input_hash, extra_json),
            )
            conn.commit()
        except Exception as exc:
            log.error("Logger DB write error: %s", exc)


def get_all_logs(limit: int = 500) -> list[dict]:
    """Return recent log rows as dicts (for dashboard table)."""
    conn = _get_conn()
    cur = conn.execute(
        """
        SELECT id, timestamp, event_type, layer, label, reason, sha256
        FROM sanitization_log
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    )
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, row)) for row in cur.fetchall()]


def get_label_counts() -> dict[str, int]:
    """Return label distribution for pie chart."""
    conn = _get_conn()
    cur = conn.execute(
        "SELECT label, COUNT(*) FROM sanitization_log GROUP BY label"
    )
    return {row[0]: row[1] for row in cur.fetchall()}


def get_hourly_counts(hours: int = 24) -> list[dict]:
    """Return per-hour event counts for timeline chart."""
    conn = _get_conn()
    cur = conn.execute(
        """
        SELECT strftime('%Y-%m-%dT%H:00:00', timestamp) AS hour,
               COUNT(*) AS count
        FROM sanitization_log
        WHERE timestamp >= datetime('now', ?)
        GROUP BY hour
        ORDER BY hour
        """,
        (f"-{hours} hours",),
    )
    return [{"hour": row[0], "count": row[1]} for row in cur.fetchall()]


def get_block_rate_by_day(days: int = 7) -> list[dict]:
    """Return daily block rate for bar chart."""
    conn = _get_conn()
    cur = conn.execute(
        """
        SELECT
            strftime('%Y-%m-%d', timestamp) AS day,
            SUM(CASE WHEN label != 'SAFE' THEN 1 ELSE 0 END) AS blocked,
            COUNT(*) AS total
        FROM sanitization_log
        WHERE timestamp >= datetime('now', ?)
        GROUP BY day
        ORDER BY day
        """,
        (f"-{days} days",),
    )
    rows = []
    for row in cur.fetchall():
        day, blocked, total = row
        rows.append({
            "day": day,
            "blocked": blocked,
            "total": total,
            "block_rate": round(blocked / total * 100, 1) if total else 0.0,
        })
    return rows


def export_csv(output_path: str) -> int:
    """Export all logs to CSV. Returns number of rows written."""
    import csv
    rows = get_all_logs(limit=100_000)
    if not rows:
        return 0
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


def close() -> None:
    """Close active SQLite connection on shutdown."""
    global _conn
    with _lock:
        if _conn is not None:
            try:
                _conn.close()
            except Exception:
                pass
            _conn = None

