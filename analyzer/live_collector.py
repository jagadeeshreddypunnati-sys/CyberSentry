"""Version 3.0: Live host & network surroundings telemetry collector."""

from __future__ import annotations

import os
import platform
import socket
from datetime import datetime
from typing import Any, Dict, List

import psutil


def collect_live_network_telemetry(max_connections: int = 200) -> Dict[str, Any]:
    """Capture real-time active network connections and host metrics using psutil.

    Returns structured connection records and synthetic firewall-compatible log records
    so LogGuard's detection and prediction engines can analyze live surroundings directly.
    """
    now = datetime.now()
    hostname = socket.gethostname()
    connections_list: List[Dict[str, Any]] = []
    firewall_records: List[Dict[str, Any]] = []
    listening_ports: List[int] = []

    try:
        raw_conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError, OSError):
        raw_conns = []

    for conn in raw_conns[:max_connections]:
        laddr_ip = conn.laddr.ip if conn.laddr else ""
        laddr_port = conn.laddr.port if conn.laddr else None
        raddr_ip = conn.raddr.ip if conn.raddr else ""
        raddr_port = conn.raddr.port if conn.raddr else None
        status = conn.status or "NONE"
        proto = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"

        proc_name = "unknown"
        if conn.pid:
            try:
                proc_name = psutil.Process(conn.pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                proc_name = f"pid:{conn.pid}"

        if status == "LISTEN" and laddr_port is not None:
            listening_ports.append(int(laddr_port))

        connections_list.append(
            {
                "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
                "process": proc_name,
                "pid": conn.pid or 0,
                "proto": proto,
                "local_ip": laddr_ip,
                "local_port": laddr_port,
                "remote_ip": raddr_ip or "-",
                "remote_port": raddr_port or 0,
                "status": status,
            }
        )

        # Convert remote connections into firewall-compatible records for port/anomaly analysis
        if raddr_ip and raddr_ip not in ("127.0.0.1", "::1", "0.0.0.0"):
            firewall_records.append(
                {
                    "log_type": "firewall",
                    "date": now.strftime("%b %d"),
                    "time": now.strftime("%H:%M:%S"),
                    "timestamp": now,
                    "action": "ALLOW" if status == "ESTABLISHED" else status,
                    "ip": raddr_ip,
                    "src_ip": raddr_ip,
                    "dst_ip": laddr_ip,
                    "proto": proto,
                    "src_port": raddr_port,
                    "dst_port": int(laddr_port) if laddr_port else 0,
                    "raw": (
                        f"{now.strftime('%b %d %H:%M:%S')} {hostname} live-net: "
                        f"[{status}] SRC={raddr_ip} DST={laddr_ip} PROTO={proto} "
                        f"SPT={raddr_port or 0} DPT={laddr_port or 0} PROC={proc_name}"
                    ),
                }
            )

    cpu_percent = psutil.cpu_percent(interval=0.1)
    mem_percent = psutil.virtual_memory().percent

    return {
        "captured_at": now.strftime("%Y-%m-%d %H:%M:%S"),
        "hostname": hostname,
        "os": f"{platform.system()} {platform.release()}",
        "cpu_percent": cpu_percent,
        "memory_percent": mem_percent,
        "total_connections": len(connections_list),
        "listening_ports": sorted(set(listening_ports)),
        "connections": connections_list,
        "firewall_records": firewall_records,
    }


def tail_log_file(file_path: str, last_n_lines: int = 200) -> str:
    """Read the last N lines of a log file for live log monitoring."""
    if not file_path or not os.path.exists(file_path):
        return ""
    with open(file_path, "r", encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    return "".join(lines[-last_n_lines:])
