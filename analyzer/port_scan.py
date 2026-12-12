"""Module 3D: Firewall port-scan detection."""

from __future__ import annotations

from datetime import timedelta
from typing import Any, Dict, List

import pandas as pd


def detect_port_scans(
    firewall_records: List[Dict[str, Any]],
    unique_port_threshold: int = 20,
    window_minutes: int = 5,
) -> Dict[str, Any]:
    """Detect possible port scanning based on unique destination ports per source IP."""
    if not firewall_records:
        return {"ports_by_ip": {}, "alerts": []}

    df = pd.DataFrame(firewall_records)
    if "src_ip" not in df.columns or "dst_port" not in df.columns:
        return {"ports_by_ip": {}, "alerts": []}

    ports_by_ip: Dict[str, int] = {}
    alerts: List[Dict[str, Any]] = []
    window_delta = timedelta(minutes=window_minutes)

    for src_ip, group in df.groupby("src_ip"):
        ip_str = str(src_ip)
        total_unique_ports = int(group["dst_port"].nunique())
        ports_by_ip[ip_str] = total_unique_ports

        rows = group.dropna(subset=["dst_port"]).sort_values("timestamp") if "timestamp" in group.columns else group
        max_unique_in_window = total_unique_ports
        window_start = None
        window_end = None

        if "timestamp" in rows.columns and not rows["timestamp"].dropna().empty:
            ts_ports = [
                (row["timestamp"], int(row["dst_port"]))
                for _, row in rows.dropna(subset=["timestamp"]).iterrows()
            ]
            max_unique_in_window = 0
            left = 0
            for right in range(len(ts_ports)):
                while ts_ports[right][0] - ts_ports[left][0] > window_delta:
                    left += 1
                unique_in_win = len({p for _, p in ts_ports[left : right + 1]})
                if unique_in_win > max_unique_in_window:
                    max_unique_in_window = unique_in_win
                    window_start = ts_ports[left][0]
                    window_end = ts_ports[right][0]

        if max_unique_in_window >= unique_port_threshold:
            sample_ports = sorted({int(p) for p in group["dst_port"].dropna().tolist()})[:10]
            severity = "HIGH" if max_unique_in_window >= 20 else "MEDIUM"
            alerts.append(
                {
                    "ip": ip_str,
                    "detection": "Port Scan",
                    "unique_ports": total_unique_ports,
                    "unique_ports_in_window": max_unique_in_window,
                    "ports_sample": sample_ports,
                    "timestamp": window_end.isoformat() if window_end else "",
                    "first_seen": window_start.isoformat() if window_start else "",
                    "last_seen": window_end.isoformat() if window_end else "",
                    "reason": (
                        f"Possible port scanning activity: {max_unique_in_window} unique destination ports "
                        f"probed within {window_minutes} minutes (sample: {sample_ports[:5]})."
                    ),
                    "severity": severity,
                }
            )

    alerts.sort(key=lambda a: a["unique_ports_in_window"], reverse=True)
    return {
        "ports_by_ip": ports_by_ip,
        "alerts": alerts,
    }
