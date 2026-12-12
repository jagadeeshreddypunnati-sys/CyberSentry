"""SQLite storage for LogGuard analysis runs and historical alerts."""

from __future__ import annotations

import os
import sqlite3
from typing import Any, Dict, List


def init_db(db_path: str = "reports/history.db") -> None:
    """Create analysis_history and alert_history tables if they do not exist."""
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
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alert_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                generated_at TEXT NOT NULL,
                ip TEXT NOT NULL,
                detection TEXT NOT NULL,
                severity TEXT NOT NULL,
                reason TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ip_policy (
                ip TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                note TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def save_analysis_history(report_data: Dict[str, Any], db_path: str = "reports/history.db") -> None:
    """Persist a summary row and its individual alerts into SQLite."""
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
        for alert in report_data.get("alerts", []):
            conn.execute(
                """
                INSERT INTO alert_history (generated_at, ip, detection, severity, reason)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    report_data["generated_at"],
                    str(alert.get("ip", "")),
                    str(alert.get("detection", "")),
                    str(alert.get("severity", "LOW")),
                    str(alert.get("reason", "")),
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


def get_alert_history(db_path: str = "reports/history.db", limit: int = 50) -> List[Dict[str, Any]]:
    """Fetch recent individual historical alerts from SQLite."""
    if not os.path.exists(db_path):
        return []
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM alert_history ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def set_ip_policy(
    ip: str,
    status: str,
    note: str = "",
    db_path: str = "reports/history.db",
) -> None:
    """Block or Whitelist an IP in SQLite ip_policy."""
    from datetime import datetime

    init_db(db_path)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO ip_policy (ip, status, note, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
                status = excluded.status,
                note = excluded.note,
                updated_at = excluded.updated_at
            """,
            (ip, status.upper(), note, now),
        )
        conn.commit()


def get_ip_policies(db_path: str = "reports/history.db") -> List[Dict[str, Any]]:
    """Return all IP policy entries (BLOCKED / WHITELISTED)."""
    if not os.path.exists(db_path):
        return []
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM ip_policy ORDER BY updated_at DESC").fetchall()
    return [dict(row) for row in rows]
