"""Module 3A: Brute-force login attack detection."""

from __future__ import annotations

from datetime import timedelta
from typing import Any, Dict, List

import pandas as pd

FAILED_EVENTS = {"Failed password", "Invalid user"}


def detect_brute_force(
    auth_records: List[Dict[str, Any]],
    threshold: int = 5,
    window_minutes: int = 5,
) -> Dict[str, Any]:
    """Detect repeated failed SSH login attempts within a sliding time window.

    Returns a dictionary containing:
      - total_failed_attempts: total failed login rows in auth_records
      - failed_by_ip: mapping of IP -> total failed attempts
      - alerts: list of brute-force alert dictionaries
    """
    if not auth_records:
        return {"total_failed_attempts": 0, "failed_by_ip": {}, "alerts": []}

    df = pd.DataFrame(auth_records)
    if "event" not in df.columns or "ip" not in df.columns:
        return {"total_failed_attempts": 0, "failed_by_ip": {}, "alerts": []}

    failed_df = df[df["event"].isin(FAILED_EVENTS)].copy()
    if failed_df.empty:
        return {"total_failed_attempts": 0, "failed_by_ip": {}, "alerts": []}

    failed_by_ip = failed_df["ip"].value_counts().to_dict()
    alerts: List[Dict[str, Any]] = []
    window_delta = timedelta(minutes=window_minutes)

    for ip, group in failed_df.groupby("ip"):
        total_count = int(len(group))
        timestamps = sorted(ts for ts in group["timestamp"].dropna().tolist())

        max_in_window = total_count
        window_start = timestamps[0] if timestamps else None
        window_end = timestamps[-1] if timestamps else None

        if timestamps:
            max_in_window = 0
            left = 0
            for right in range(len(timestamps)):
                while timestamps[right] - timestamps[left] > window_delta:
                    left += 1
                count = right - left + 1
                if count > max_in_window:
                    max_in_window = count
                    window_start = timestamps[left]
                    window_end = timestamps[right]

        if max_in_window >= threshold:
            severity = "HIGH" if total_count >= 20 or max_in_window >= 10 else "MEDIUM"
            alerts.append(
                {
                    "ip": ip,
                    "detection": "Brute Force",
                    "failed_attempts": total_count,
                    "attempts_in_window": max_in_window,
                    "window_minutes": window_minutes,
                    "timestamp": window_end.isoformat() if window_end else "",
                    "first_seen": window_start.isoformat() if window_start else "",
                    "last_seen": window_end.isoformat() if window_end else "",
                    "reason": (
                        f"Possible brute-force attack: {max_in_window} failed login attempts "
                        f"within {window_minutes} minutes (total: {total_count})."
                    ),
                    "severity": severity,
                }
            )

    alerts.sort(key=lambda a: a["failed_attempts"], reverse=True)
    return {
        "total_failed_attempts": int(len(failed_df)),
        "failed_by_ip": {str(k): int(v) for k, v in failed_by_ip.items()},
        "alerts": alerts,
    }
