"""SQLite persistence for Satark checked links & scam report history."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

DB_PATH = (
    Path("/tmp/satark_history.db")
    if os.getenv("AWS_LAMBDA_FUNCTION_NAME")
    else Path(__file__).resolve().parent.parent / "satark_history.db"
)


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
    """Create the reports and guard_events tables if they do not already exist."""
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
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS guard_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                channel TEXT NOT NULL,
                sender TEXT NOT NULL,
                subject TEXT NOT NULL,
                preview TEXT NOT NULL,
                full_text TEXT NOT NULL,
                guard_badge TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                category TEXT NOT NULL,
                upi_details_json TEXT NOT NULL,
                reasons_json TEXT NOT NULL,
                action_hint_json TEXT NOT NULL,
                fingerprint TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sanity_lock_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                untrusted_host TEXT NOT NULL,
                page_url TEXT NOT NULL,
                claimed_brand TEXT NOT NULL,
                official_domain TEXT NOT NULL,
                field_type TEXT NOT NULL,
                action_taken TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT 'extension'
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


def save_guard_event(
    channel: str,
    sender: str,
    subject: str,
    preview: str,
    full_text: str,
    guard_badge: str,
    risk_score: int,
    risk_level: str,
    category: str,
    upi_details: dict[str, Any],
    reasons: list[dict[str, Any]],
    action_hint: dict[str, str],
) -> int:
    """Upsert a scanned message into guard_events, deduplicating identical live previews."""
    init_db()
    created_at = datetime.now(timezone.utc).isoformat()
    fingerprint = f"{channel}::{sender.strip().lower()[:120]}::{preview.strip().lower()[:200]}"

    with get_connection() as conn:
        existing = conn.execute(
            "SELECT id FROM guard_events WHERE fingerprint = ? ORDER BY id DESC LIMIT 1",
            (fingerprint,),
        ).fetchone()
        if existing:
            conn.execute(
                """
                UPDATE guard_events
                SET created_at = ?, full_text = ?, guard_badge = ?, risk_score = ?,
                    risk_level = ?, category = ?, upi_details_json = ?, reasons_json = ?,
                    action_hint_json = ?
                WHERE id = ?
                """,
                (
                    created_at,
                    full_text[:4000],
                    guard_badge,
                    risk_score,
                    risk_level,
                    category,
                    json.dumps(upi_details, ensure_ascii=False),
                    json.dumps(reasons, ensure_ascii=False),
                    json.dumps(action_hint, ensure_ascii=False),
                    existing["id"],
                ),
            )
            conn.commit()
            return int(existing["id"])

        cursor = conn.execute(
            """
            INSERT INTO guard_events (
                created_at, channel, sender, subject, preview, full_text,
                guard_badge, risk_score, risk_level, category,
                upi_details_json, reasons_json, action_hint_json, fingerprint
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                created_at,
                channel,
                sender[:200],
                subject[:300],
                preview[:400],
                full_text[:4000],
                guard_badge,
                risk_score,
                risk_level,
                category,
                json.dumps(upi_details, ensure_ascii=False),
                json.dumps(reasons, ensure_ascii=False),
                json.dumps(action_hint, ensure_ascii=False),
                fingerprint,
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_guard_feed(limit: int = 50, channel: str | None = None, badge: str | None = None) -> dict[str, Any]:
    """Return live Message & Gmail Guard events plus aggregate red/green counts."""
    init_db()
    clauses: list[str] = []
    params: list[Any] = []
    if channel and channel != "all":
        clauses.append("channel = ?")
        params.append(channel)
    if badge and badge in {"red_dot", "green_tick"}:
        clauses.append("guard_badge = ?")
        params.append(badge)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with get_connection() as conn:
        rows = conn.execute(
            f"SELECT * FROM guard_events {where_sql} ORDER BY id DESC LIMIT ?",
            (*params, limit),
        ).fetchall()
        stat_rows = conn.execute(
            "SELECT guard_badge, COUNT(*) AS cnt FROM guard_events GROUP BY guard_badge"
        ).fetchall()
        chan_rows = conn.execute(
            "SELECT channel, COUNT(*) AS cnt FROM guard_events GROUP BY channel"
        ).fetchall()

    stats = {"total": 0, "red_dot": 0, "green_tick": 0, "google_messages": 0, "gmail": 0, "manual_upi": 0}
    for sr in stat_rows:
        cnt = int(sr["cnt"])
        if sr["guard_badge"] in stats:
            stats[sr["guard_badge"]] = cnt
        stats["total"] += cnt
    for cr in chan_rows:
        if cr["channel"] in stats:
            stats[cr["channel"]] = int(cr["cnt"])

    items: list[dict[str, Any]] = []
    for row in rows:
        items.append(
            {
                "id": row["id"],
                "created_at": row["created_at"],
                "channel": row["channel"],
                "sender": row["sender"],
                "subject": row["subject"],
                "preview": row["preview"],
                "full_text": row["full_text"],
                "guard_badge": row["guard_badge"],
                "risk_score": row["risk_score"],
                "risk_level": row["risk_level"],
                "category": row["category"],
                "upi_details": json.loads(row["upi_details_json"]),
                "reasons": json.loads(row["reasons_json"]),
                "action_hint": json.loads(row["action_hint_json"]),
            }
        )
    return {"stats": stats, "items": items}


def delete_guard_item(item_id: int) -> bool:
    """Delete one guard item by ID (e.g. user deletes a red-dot scam message)."""
    init_db()
    with get_connection() as conn:
        cursor = conn.execute("DELETE FROM guard_events WHERE id = ?", (item_id,))
        conn.commit()
        return cursor.rowcount > 0


def clear_guard_feed() -> None:
    """Clear all saved guard events."""
    init_db()
    with get_connection() as conn:
        conn.execute("DELETE FROM guard_events")
        conn.commit()


def save_sanity_lock_event(
    untrusted_host: str,
    page_url: str,
    claimed_brand: str,
    official_domain: str,
    field_type: str,
    action_taken: str = "locked_submit",
    source: str = "extension",
) -> int:
    """Log a 20-Second Sanity Lock credential-freeze intervention."""
    init_db()
    created_at = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO sanity_lock_events (
                created_at, untrusted_host, page_url, claimed_brand,
                official_domain, field_type, action_taken, source
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                created_at,
                untrusted_host[:180],
                page_url[:500],
                claimed_brand[:80],
                official_domain[:120],
                field_type[:80],
                action_taken[:60],
                source[:40],
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_sanity_lock_feed(limit: int = 30) -> dict[str, Any]:
    """Return recent 20-Second Sanity Lock events and protection statistics."""
    init_db()
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM sanity_lock_events ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        total_row = conn.execute("SELECT COUNT(*) AS cnt FROM sanity_lock_events").fetchone()
        aborted_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM sanity_lock_events WHERE action_taken IN ('locked_submit', 'left_safely')"
        ).fetchone()
        brands_row = conn.execute(
            "SELECT COUNT(DISTINCT official_domain) AS cnt FROM sanity_lock_events"
        ).fetchone()

    items = [
        {
            "id": r["id"],
            "created_at": r["created_at"],
            "untrusted_host": r["untrusted_host"],
            "page_url": r["page_url"],
            "claimed_brand": r["claimed_brand"],
            "official_domain": r["official_domain"],
            "field_type": r["field_type"],
            "action_taken": r["action_taken"],
            "source": r["source"],
        }
        for r in rows
    ]
    return {
        "stats": {
            "total_locks": int(total_row["cnt"]) if total_row else 0,
            "credentials_saved": int(aborted_row["cnt"]) if aborted_row else 0,
            "brands_protected": int(brands_row["cnt"]) if brands_row else 0,
        },
        "items": items,
    }


def clear_sanity_lock_feed() -> None:
    """Clear stored Sanity Lock logs."""
    init_db()
    with get_connection() as conn:
        conn.execute("DELETE FROM sanity_lock_events")
        conn.commit()
