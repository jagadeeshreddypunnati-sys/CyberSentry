"""Module 1 & 2: Log file validation, reading, and structured parsing."""

from __future__ import annotations

import os
import re
from datetime import datetime
from typing import Any, Dict, List, Optional

import pandas as pd

SUPPORTED_EXTENSIONS = {".log", ".txt"}
MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024  # 50 MB

# SSH auth.log pattern:
# Dec 12 10:20:01 server sshd[1234]: Failed password for root from 192.168.1.10 port 5001 ssh2
SSH_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+"
    r"(?P<event>Failed password|Accepted password|Accepted publickey|Invalid user)\s+"
    r"(?:for\s+(?:invalid user\s+)?)?(?P<username>\S+)\s+"
    r"from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"port\s+(?P<port>\d+)"
)

# Apache/Nginx combined/common access.log pattern:
# 192.168.1.20 - - [12/Dec/2026:10:01:12 +0000] "GET / HTTP/1.1" 200 2048 "-" "Mozilla/5.0"
ACCESS_PATTERN = re.compile(
    r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+(?P<protocol>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\d+|-)'
    r'(?:\s+"(?P<referrer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
)

# Firewall log pattern (UFW / iptables style):
# Dec 12 10:21:00 fw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=192.168.1.30 DST=10.0.0.5 PROTO=TCP SPT=60001 DPT=21
FIREWALL_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+.*?\[(?:UFW|IPTABLES)\s+(?P<action>BLOCK|ALLOW|DROP|REJECT)\].*?"
    r"SRC=(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"DST=(?P<dst_ip>\d{1,3}(?:\.\d{1,3}){3})\s+.*?"
    r"PROTO=(?P<proto>\w+)\s+"
    r"(?:SPT=(?P<src_port>\d+)\s+)?"
    r"DPT=(?P<dst_port>\d+)"
)


def _parse_syslog_timestamp(month: str, day: str, time_str: str, year: Optional[int] = None) -> Optional[datetime]:
    """Parse syslog-style timestamp (e.g., 'Dec 12 10:20:01') into a datetime object."""
    target_year = year or datetime.now().year
    try:
        return datetime.strptime(f"{target_year} {month} {int(day):02d} {time_str}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def _parse_access_timestamp(ts_str: str) -> Optional[datetime]:
    """Parse Apache/Nginx timestamp (e.g., '12/Dec/2026:10:01:12 +0000')."""
    ts_clean = ts_str.split()[0]
    try:
        return datetime.strptime(ts_clean, "%d/%b/%Y:%H:%M:%S")
    except ValueError:
        return None


def validate_log_file(file_path: str, max_size_bytes: int = MAX_FILE_SIZE_BYTES) -> None:
    """Validate that a log file exists, is a regular file, has a supported extension, and is within size limits."""
    if not file_path or not os.path.exists(file_path):
        raise FileNotFoundError(f"Log file not found: {file_path}")
    if not os.path.isfile(file_path):
        raise ValueError(f"Path is not a regular file: {file_path}")

    _, ext = os.path.splitext(file_path.lower())
    if ext and ext not in SUPPORTED_EXTENSIONS:
        raise ValueError(f"Unsupported file extension '{ext}'. Supported: {', '.join(sorted(SUPPORTED_EXTENSIONS))}")

    size = os.path.getsize(file_path)
    if size > max_size_bytes:
        raise ValueError(f"File size ({size} bytes) exceeds maximum allowed ({max_size_bytes} bytes).")


def detect_log_type(content: str, filename: Optional[str] = None) -> str:
    """Infer log type ('auth', 'access', or 'firewall') from filename or sample lines."""
    if filename:
        lower_name = os.path.basename(filename).lower()
        if "auth" in lower_name or "ssh" in lower_name:
            return "auth"
        if "access" in lower_name or "nginx" in lower_name or "apache" in lower_name:
            return "access"
        if "firewall" in lower_name or "ufw" in lower_name or "iptables" in lower_name:
            return "firewall"

    for line in content.splitlines()[:25]:
        stripped = line.strip()
        if not stripped:
            continue
        if SSH_PATTERN.match(stripped):
            return "auth"
        if ACCESS_PATTERN.match(stripped):
            return "access"
        if FIREWALL_PATTERN.match(stripped):
            return "firewall"

    return "unknown"


def parse_log_content(
    content: str,
    log_type: Optional[str] = None,
    filename: Optional[str] = None,
    default_year: Optional[int] = None,
) -> Dict[str, Any]:
    """Parse raw log text into structured records and a Pandas DataFrame."""
    resolved_type = log_type or detect_log_type(content, filename=filename)
    records: List[Dict[str, Any]] = []
    malformed_lines: List[str] = []
    total_lines = 0

    for line in content.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        total_lines += 1

        parsed: Optional[Dict[str, Any]] = None
        if resolved_type == "auth":
            parsed = _parse_ssh_line(stripped, default_year=default_year)
        elif resolved_type == "access":
            parsed = _parse_access_line(stripped)
        elif resolved_type == "firewall":
            parsed = _parse_firewall_line(stripped, default_year=default_year)
        else:
            parsed = (
                _parse_ssh_line(stripped, default_year=default_year)
                or _parse_access_line(stripped)
                or _parse_firewall_line(stripped, default_year=default_year)
            )

        if parsed is not None:
            records.append(parsed)
        else:
            malformed_lines.append(stripped)

    df = pd.DataFrame(records) if records else pd.DataFrame()
    return {
        "log_type": resolved_type,
        "records": records,
        "dataframe": df,
        "total_lines": total_lines,
        "parsed_count": len(records),
        "malformed_count": len(malformed_lines),
        "malformed_lines": malformed_lines[:20],
    }


def _parse_ssh_line(line: str, default_year: Optional[int] = None) -> Optional[Dict[str, Any]]:
    match = SSH_PATTERN.match(line)
    if not match:
        return None
    data = match.groupdict()
    ts = _parse_syslog_timestamp(data["month"], data["day"], data["time"], year=default_year)
    return {
        "log_type": "auth",
        "date": f"{data['month']} {data['day']}",
        "time": data["time"],
        "timestamp": ts,
        "event": data["event"],
        "username": data["username"],
        "ip": data["ip"],
        "port": int(data["port"]),
        "raw": line,
    }


def _parse_access_line(line: str) -> Optional[Dict[str, Any]]:
    match = ACCESS_PATTERN.match(line)
    if not match:
        return None
    data = match.groupdict()
    ts = _parse_access_timestamp(data["timestamp"])
    size_val = int(data["size"]) if data["size"].isdigit() else 0
    return {
        "log_type": "access",
        "ip": data["ip"],
        "timestamp": ts,
        "method": data["method"],
        "path": data["path"],
        "status": int(data["status"]),
        "size": size_val,
        "user_agent": data.get("user_agent") or "",
        "raw": line,
    }


def _parse_firewall_line(line: str, default_year: Optional[int] = None) -> Optional[Dict[str, Any]]:
    match = FIREWALL_PATTERN.match(line)
    if not match:
        return None
    data = match.groupdict()
    ts = _parse_syslog_timestamp(data["month"], data["day"], data["time"], year=default_year)
    return {
        "log_type": "firewall",
        "date": f"{data['month']} {data['day']}",
        "time": data["time"],
        "timestamp": ts,
        "action": data["action"],
        "ip": data["src_ip"],
        "src_ip": data["src_ip"],
        "dst_ip": data["dst_ip"],
        "proto": data["proto"],
        "src_port": int(data["src_port"]) if data.get("src_port") else None,
        "dst_port": int(data["dst_port"]),
        "raw": line,
    }


def parse_log_file(
    file_path: str,
    log_type: Optional[str] = None,
    default_year: Optional[int] = None,
) -> Dict[str, Any]:
    """Validate, read, and parse a log file from disk."""
    validate_log_file(file_path)
    with open(file_path, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()
    return parse_log_content(
        content,
        log_type=log_type,
        filename=file_path,
        default_year=default_year,
    )
