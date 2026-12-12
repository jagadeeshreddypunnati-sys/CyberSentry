"""Module 3C: Web server attack pattern detection."""

from __future__ import annotations

import re
from typing import Any, Dict, List
from urllib.parse import unquote

import pandas as pd

SQLI_PATTERNS = [
    re.compile(r"(?:\bOR\b|\bAND\b)\s+\d+\s*=\s*\d+", re.IGNORECASE),
    re.compile(r"'\s*(?:OR|AND)\s*'\d*'\s*=\s*'\d*", re.IGNORECASE),
    re.compile(r"\bUNION\s+(?:ALL\s+)?SELECT\b", re.IGNORECASE),
    re.compile(r"(?:--|;)\s*(?:DROP|DELETE|INSERT|UPDATE|SELECT)\b", re.IGNORECASE),
]

TRAVERSAL_PATTERNS = [
    re.compile(r"\.\./|\.\.\\", re.IGNORECASE),
    re.compile(r"/etc/passwd|/etc/shadow|boot\.ini|win\.ini", re.IGNORECASE),
]

XSS_PATTERNS = [
    re.compile(r"<script\b|javascript:|onerror\s*=|onload\s*=", re.IGNORECASE),
]

CMD_INJECTION_PATTERNS = [
    re.compile(r"(?:;|\||&&|\$\()\s*(?:cat|ls|whoami|id|uname|curl|wget|bash|sh)\b", re.IGNORECASE),
]

SCANNER_USER_AGENTS = ("sqlmap", "nikto", "nmap", "gobuster", "dirbuster", "hydra", "masscan", "zgrab")

SENSITIVE_PATHS = (
    "/admin",
    "/admin.php",
    "/.env",
    "/.git",
    "/wp-login.php",
    "/wp-admin",
    "/phpmyadmin",
    "/config.bak",
    "/backup.zip",
    "/secret",
    "/old-admin",
)

LOGIN_PATHS = ("/login", "/login.php", "/wp-login.php", "/signin", "/admin/login")


def _classify_request(path: str, status: int, user_agent: str = "") -> List[str]:
    """Return suspicious pattern labels for a single HTTP request, if any."""
    decoded_path = unquote(path or "")
    lower_path = decoded_path.lower()
    lower_ua = (user_agent or "").lower()
    findings: List[str] = []

    if any(p.search(decoded_path) for p in SQLI_PATTERNS):
        findings.append("Possible SQL injection pattern")

    if any(p.search(decoded_path) for p in TRAVERSAL_PATTERNS):
        findings.append("Possible directory traversal pattern")

    if any(p.search(decoded_path) for p in XSS_PATTERNS):
        findings.append("Possible XSS payload pattern")

    if any(p.search(decoded_path) for p in CMD_INJECTION_PATTERNS):
        findings.append("Possible command injection pattern")

    if any(lower_path.startswith(s) or s in lower_path for s in SENSITIVE_PATHS):
        findings.append("Sensitive path probing")

    if any(ua in lower_ua for ua in SCANNER_USER_AGENTS):
        findings.append("Automated vulnerability scanner user-agent")

    return findings


def detect_web_attacks(
    access_records: List[Dict[str, Any]],
    not_found_threshold: int = 5,
    login_attempt_threshold: int = 5,
) -> Dict[str, Any]:
    """Analyze web access logs for suspicious patterns without flagging normal traffic."""
    if not access_records:
        return {"total_suspicious_requests": 0, "suspicious_by_ip": {}, "alerts": []}

    df = pd.DataFrame(access_records)
    if "ip" not in df.columns or "path" not in df.columns:
        return {"total_suspicious_requests": 0, "suspicious_by_ip": {}, "alerts": []}

    suspicious_by_ip: Dict[str, int] = {}
    alerts: List[Dict[str, Any]] = []
    total_suspicious_requests = 0

    for ip, group in df.groupby("ip"):
        ip_str = str(ip)
        pattern_hits: List[str] = []
        ip_suspicious_count = 0
        timestamps = sorted(ts for ts in group["timestamp"].dropna().tolist())
        last_ts = timestamps[-1].isoformat() if timestamps else ""

        for _, row in group.iterrows():
            path = str(row.get("path", ""))
            status = int(row.get("status", 0))
            ua = str(row.get("user_agent", ""))
            row_findings = _classify_request(path, status, ua)
            if row_findings:
                ip_suspicious_count += 1
                pattern_hits.extend(row_findings)

        not_found_count = int((group["status"] == 404).sum()) if "status" in group.columns else 0
        if not_found_count >= not_found_threshold:
            pattern_hits.append(f"Excessive HTTP 404 responses ({not_found_count})")
            ip_suspicious_count = max(ip_suspicious_count, not_found_count)

        login_hits = int(
            group["path"]
            .astype(str)
            .str.lower()
            .apply(lambda p: any(p.startswith(lp) for lp in LOGIN_PATHS))
            .sum()
        )
        failed_login_http = int(
            group[
                group["path"].astype(str).str.lower().apply(lambda p: any(p.startswith(lp) for lp in LOGIN_PATHS))
                & (group["status"].isin([401, 403]))
            ].shape[0]
        )
        if failed_login_http >= login_attempt_threshold or login_hits >= login_attempt_threshold * 2:
            pattern_hits.append(f"Repeated login page requests ({login_hits} total, {failed_login_http} denied)")
            ip_suspicious_count = max(ip_suspicious_count, failed_login_http or login_hits)

        if pattern_hits:
            unique_reasons = sorted(set(pattern_hits))
            has_injection_or_traversal = any(
                "SQL injection" in r
                or "directory traversal" in r
                or "XSS" in r
                or "command injection" in r
                for r in unique_reasons
            )
            severity = (
                "HIGH"
                if (has_injection_or_traversal and ip_suspicious_count >= 5)
                else ("MEDIUM" if has_injection_or_traversal or ip_suspicious_count >= 5 else "LOW")
            )
            suspicious_by_ip[ip_str] = ip_suspicious_count
            total_suspicious_requests += ip_suspicious_count
            alerts.append(
                {
                    "ip": ip_str,
                    "detection": "Suspicious Web Activity",
                    "suspicious_requests": ip_suspicious_count,
                    "timestamp": last_ts,
                    "reason": "; ".join(unique_reasons),
                    "severity": severity,
                }
            )

    alerts.sort(key=lambda a: a["suspicious_requests"], reverse=True)
    return {
        "total_suspicious_requests": total_suspicious_requests,
        "suspicious_by_ip": suspicious_by_ip,
        "alerts": alerts,
    }
