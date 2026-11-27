"""SQLite persistence layer for SafeLink URL scan history."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    score INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    verdict_level TEXT NOT NULL,
    summary TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    analysis_type TEXT NOT NULL DEFAULT 'heuristic',
    verified_intelligence INTEGER NOT NULL DEFAULT 0,
    anatomy_json TEXT NOT NULL,
    checks_json TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    analyzed_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
"""


def _connect(db_path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str | Path) -> None:
    """Create the SQLite database file and schema if they do not exist."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with closing(_connect(db_path)) as conn:
        with conn:
            conn.executescript(SCHEMA_SQL)


def save_scan(db_path: str | Path, report: dict[str, Any]) -> dict[str, Any]:
    """Insert a completed scan report into SQLite and return the stored record."""
    with closing(_connect(db_path)) as conn:
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO scan_history (
                    url,
                    normalized_url,
                    score,
                    verdict,
                    verdict_level,
                    summary,
                    recommendation,
                    analysis_type,
                    verified_intelligence,
                    anatomy_json,
                    checks_json,
                    metadata_json,
                    analyzed_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report["url"],
                    report["normalizedUrl"],
                    int(report["score"]),
                    report["verdict"],
                    report["verdictLevel"],
                    report["summary"],
                    report["recommendation"],
                    report.get("analysisType", "heuristic"),
                    1 if report.get("verifiedIntelligence") else 0,
                    json.dumps(report["anatomy"]),
                    json.dumps(report["checks"]),
                    json.dumps(report.get("analysisMetadata", {})),
                    report["analyzedAt"],
                ),
            )
            record_id = cursor.lastrowid

    saved = dict(report)
    saved["id"] = record_id
    return saved


def _row_to_report(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "ok": True,
        "url": row["url"],
        "normalizedUrl": row["normalized_url"],
        "score": row["score"],
        "verdict": row["verdict"],
        "verdictLevel": row["verdict_level"],
        "summary": row["summary"],
        "recommendation": row["recommendation"],
        "analysisType": row["analysis_type"],
        "verifiedIntelligence": bool(row["verified_intelligence"]),
        "anatomy": json.loads(row["anatomy_json"]),
        "checks": json.loads(row["checks_json"]),
        "analysisMetadata": json.loads(row["metadata_json"]),
        "analyzedAt": row["analyzed_at"],
    }


def get_history(db_path: str | Path, limit: int = 50) -> list[dict[str, Any]]:
    """Retrieve recent scan reports ordered from newest to oldest."""
    with closing(_connect(db_path)) as conn:
        rows = conn.execute(
            """
            SELECT
                id,
                url,
                normalized_url,
                score,
                verdict,
                verdict_level,
                summary,
                recommendation,
                analysis_type,
                verified_intelligence,
                anatomy_json,
                checks_json,
                metadata_json,
                analyzed_at
            FROM scan_history
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [_row_to_report(row) for row in rows]


def clear_history(db_path: str | Path) -> int:
    """Delete all scan history rows and return the number of deleted rows."""
    with closing(_connect(db_path)) as conn:
        with conn:
            cursor = conn.execute("DELETE FROM scan_history")
            return cursor.rowcount


def check_health(db_path: str | Path) -> int:
    """Verify database connectivity and return the total stored scan count."""
    with closing(_connect(db_path)) as conn:
        row = conn.execute("SELECT COUNT(*) AS total FROM scan_history").fetchone()
        return int(row["total"]) if row else 0
