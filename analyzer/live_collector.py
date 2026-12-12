"""Version 4.1: Accurate live host & network surroundings telemetry collector and analyzer."""

from __future__ import annotations

import os
import platform
import socket
from collections import Counter
from datetime import datetime
from typing import Any, Dict, List

import psutil

SENSITIVE_LISTENING_PORTS: Dict[int, tuple[str, str]] = {
    21: ("FTP", "HIGH"),
    23: ("Telnet (Unencrypted)", "HIGH"),
    135: ("MS-RPC Endpoint Mapper", "MEDIUM"),
    139: ("NetBIOS Session Service", "MEDIUM"),
    445: ("SMB File Sharing", "MEDIUM"),
    1433: ("Microsoft SQL Server", "HIGH"),
    3306: ("MySQL Database", "MEDIUM"),
    3389: ("Remote Desktop (RDP)", "MEDIUM"),
    5432: ("PostgreSQL Database", "MEDIUM"),
    5900: ("VNC Remote Desktop", "HIGH"),
    6379: ("Redis In-Memory Store", "HIGH"),
    27017: ("MongoDB Database", "HIGH"),
}

COMMON_WEB_PORTS = {53, 80, 443, 8080, 8443}


def collect_live_network_telemetry(max_connections: int = 300) -> Dict[str, Any]:
    """Capture real-time active network connections and host metrics using psutil."""
    now = datetime.now()
    hostname = socket.gethostname()
    connections_list: List[Dict[str, Any]] = []
    firewall_records: List[Dict[str, Any]] = []
    listening_ports: List[int] = []
    exposed_listening_ports: List[int] = []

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

        proc_name = "system"
        if conn.pid:
            try:
                proc_name = psutil.Process(conn.pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                proc_name = f"pid:{conn.pid}"

        if status == "LISTEN" and laddr_port is not None:
            port_num = int(laddr_port)
            listening_ports.append(port_num)
            if laddr_ip in ("0.0.0.0", "::", ""):
                exposed_listening_ports.append(port_num)

        connections_list.append(
            {
                "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
                "process": proc_name,
                "pid": conn.pid or 0,
                "proto": proto,
                "local_ip": laddr_ip,
                "local_port": laddr_port or 0,
                "remote_ip": raddr_ip or "-",
                "remote_port": raddr_port or 0,
                "status": status,
            }
        )

        # Convert active remote connections into firewall-compatible records
        if raddr_ip and raddr_ip not in ("127.0.0.1", "::1", "0.0.0.0"):
            target_port = int(raddr_port) if raddr_port else (int(laddr_port) if laddr_port else 0)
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
                    "src_port": int(laddr_port) if laddr_port else 0,
                    "dst_port": target_port,
                    "process": proc_name,
                    "status": status,
                    "raw": (
                        f"{now.strftime('%b %d %H:%M:%S')} {hostname} live-net: "
                        f"[{status}] SRC={raddr_ip} DST={laddr_ip} PROTO={proto} "
                        f"SPT={laddr_port or 0} DPT={target_port} PROC={proc_name}"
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
        "exposed_listening_ports": sorted(set(exposed_listening_ports)),
        "connections": connections_list,
        "firewall_records": firewall_records,
    }


def analyze_live_surroundings(telemetry: Dict[str, Any]) -> Dict[str, Any]:
    """Analyze live host telemetry for exposed services, non-standard ports, and connection bursts."""
    alerts: List[Dict[str, Any]] = []
    ip_findings: Dict[str, int] = {}
    captured_at = telemetry.get("captured_at", "")
    hostname = telemetry.get("hostname", "localhost")

    # 1. Check exposed listening ports on 0.0.0.0 / ::
    for port in telemetry.get("exposed_listening_ports", []):
        if port in SENSITIVE_LISTENING_PORTS:
            service_name, severity = SENSITIVE_LISTENING_PORTS[port]
            alerts.append(
                {
                    "ip": f"0.0.0.0:{port}",
                    "detection": "Exposed Listening Service",
                    "severity": severity,
                    "mitre_id": "T1046",
                    "mitre_tactic": "Discovery",
                    "mitre_technique": "Network Service Discovery",
                    "timestamp": captured_at,
                    "reason": (
                        f"Host '{hostname}' is listening on all interfaces (0.0.0.0:{port} - {service_name}). "
                        f"Restrict with firewall if external access is not required."
                    ),
                }
            )

    # 2. Analyze active remote connections for non-standard ports or high connection fan-out
    remote_conns = [
        c for c in telemetry.get("connections", [])
        if c.get("remote_ip") not in ("-", "", "127.0.0.1", "::1", "0.0.0.0")
    ]
    ip_counts = Counter(c["remote_ip"] for c in remote_conns)

    for ip, count in ip_counts.items():
        conns_for_ip = [c for c in remote_conns if c["remote_ip"] == ip]
        remote_ports = sorted({int(c["remote_port"]) for c in conns_for_ip if c.get("remote_port")})
        non_std_ports = [p for p in remote_ports if p not in COMMON_WEB_PORTS]
        procs = sorted({c.get("process", "system") for c in conns_for_ip})

        if non_std_ports:
            ip_findings[ip] = count
            alerts.append(
                {
                    "ip": ip,
                    "detection": "Non-Standard Remote Port",
                    "severity": "MEDIUM" if count >= 3 else "LOW",
                    "mitre_id": "T1071",
                    "mitre_tactic": "Command and Control",
                    "mitre_technique": "Application Layer Protocol",
                    "timestamp": captured_at,
                    "reason": (
                        f"Active connection(s) to non-standard port(s) {non_std_ports} "
                        f"via process {', '.join(procs)} ({count} socket(s))."
                    ),
                }
            )
        elif count >= 8:
            ip_findings[ip] = count
            alerts.append(
                {
                    "ip": ip,
                    "detection": "High Connection Volume",
                    "severity": "LOW",
                    "mitre_id": "T1071",
                    "mitre_tactic": "Command and Control",
                    "mitre_technique": "High-Frequency Remote Endpoint",
                    "timestamp": captured_at,
                    "reason": (
                        f"{count} concurrent sockets to {ip} on ports {remote_ports} "
                        f"from {', '.join(procs)}."
                    ),
                }
            )

    return {
        "alerts": alerts,
        "ip_findings": ip_findings,
        "remote_connection_count": len(remote_conns),
        "unique_remote_ips": len(ip_counts),
    }


def tail_log_file(file_path: str, last_n_lines: int = 200) -> str:
    """Read the last N lines of a log file for live log monitoring."""
    if not file_path or not os.path.exists(file_path):
        return ""
    with open(file_path, "r", encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    return "".join(lines[-last_n_lines:])
