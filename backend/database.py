"""SQLite persistence for Satark checked links & scam report history."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

DB_PATH = Path(__file__).resolve().parent.parent / "satark_history.db"


@contextmanager
def get_connection() -> Iterator[sqlite3.Connection]:
    """Open and reliably close a SQLite connection with row dictionary access."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_db() -> None:
    """Create the reports table if it does not already exist."""
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                input_type TEXT NOT NULL,
                raw_input TEXT NOT NULL,
                extracted_urls TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                ml_score INTEGER NOT NULL,
                rule_score INTEGER NOT NULL,
                reasons_json TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT 'web'
            )
            """
        )
        conn.commit()


def save_report(
    input_type: str,
    raw_input: str,
    extracted_urls: list[str],
    risk_score: int,
    risk_level: str,
    ml_score: int,
    rule_score: int,
    reasons: list[dict[str, Any]],
    source: str = "web",
) -> int:
    """Persist an analysis result and return its row ID."""
    init_db()
    created_at = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO reports (
                created_at, input_type, raw_input, extracted_urls,
                risk_score, risk_level, ml_score, rule_score, reasons_json, source
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                created_at,
                input_type,
                raw_input[:2000],
                json.dumps(extracted_urls),
                risk_score,
                risk_level,
                ml_score,
                rule_score,
                json.dumps(reasons, ensure_ascii=False),
                source,
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_recent_reports(limit: int = 30, risk_filter: str | None = None) -> list[dict[str, Any]]:
    """Fetch recent scan reports, optionally filtered by risk level."""
    init_db()
    with get_connection() as conn:
        if risk_filter and risk_filter in {"Safe", "Suspicious", "Dangerous"}:
            rows = conn.execute(
                "SELECT * FROM reports WHERE risk_level = ? ORDER BY id DESC LIMIT ?",
                (risk_filter, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM reports ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()

    results: list[dict[str, Any]] = []
    for row in rows:
        results.append(
            {
                "id": row["id"],
                "created_at": row["created_at"],
                "input_type": row["input_type"],
                "raw_input": row["raw_input"],
                "extracted_urls": json.loads(row["extracted_urls"]),
                "risk_score": row["risk_score"],
                "risk_level": row["risk_level"],
                "ml_score": row["ml_score"],
                "rule_score": row["rule_score"],
                "reasons": json.loads(row["reasons_json"]),
                "source": row["source"],
            }
        )
    return results


def get_stats() -> dict[str, int]:
    """Return aggregate counts of checked items by risk category."""
    init_db()
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT risk_level, COUNT(*) AS cnt FROM reports GROUP BY risk_level"
        ).fetchall()
    counts = {"total": 0, "Safe": 0, "Suspicious": 0, "Dangerous": 0}
    for row in rows:
        level = row["risk_level"]
        cnt = int(row["cnt"])
        if level in counts:
            counts[level] = cnt
        counts["total"] += cnt
    return counts


def clear_reports() -> None:
    """Delete all saved report history."""
    init_db()
    with get_connection() as conn:
        conn.execute("DELETE FROM reports")
        conn.commit()
