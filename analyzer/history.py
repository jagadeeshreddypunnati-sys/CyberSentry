"""Optional SQLite storage for LogGuard analysis history."""

from __future__ import annotations

import os
import sqlite3
from typing import Any, Dict, List


def init_db(db_path: str = "reports/history.db") -> None:
    """Create the analysis_history table if it does not exist."""
    os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS analysis_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                generated_at TEXT NOT NULL,
                total_entries INTEGER NOT NULL,
                unique_ips INTEGER NOT NULL,
                failed_login_attempts INTEGER NOT NULL,
                brute_force_events INTEGER NOT NULL,
                suspicious_web_requests INTEGER NOT NULL,
                port_scan_events INTEGER NOT NULL,
                overall_risk TEXT NOT NULL
            )
            """
        )
        conn.commit()


def save_analysis_history(report_data: Dict[str, Any], db_path: str = "reports/history.db") -> None:
    """Persist a summary row of an analysis run into SQLite."""
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO analysis_history (
                generated_at, total_entries, unique_ips, failed_login_attempts,
                brute_force_events, suspicious_web_requests, port_scan_events, overall_risk
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report_data["generated_at"],
                report_data["total_entries"],
                report_data["unique_ips"],
                report_data["failed_login_attempts"],
                report_data["brute_force_events"],
                report_data["suspicious_web_requests"],
                report_data["port_scan_events"],
                report_data["overall_risk"],
            ),
        )
        conn.commit()


def get_analysis_history(db_path: str = "reports/history.db", limit: int = 20) -> List[Dict[str, Any]]:
    """Fetch recent analysis history records from SQLite."""
    if not os.path.exists(db_path):
        return []
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM analysis_history ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]
