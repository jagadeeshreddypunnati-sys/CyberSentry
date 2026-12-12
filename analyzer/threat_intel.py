"""Version 2.0: IP classification and optional AbuseIPDB threat intelligence lookup."""

from __future__ import annotations

import ipaddress
import os
from typing import Any, Dict, List, Optional

import requests


def classify_ip_scope(ip: str) -> str:
    """Classify an IP address into Private/Internal, Loopback, Documentation, or Public."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "Invalid"

    if addr.is_loopback:
        return "Loopback"
    # RFC 5737 documentation ranges (must check before is_private in Python 3.11+)
    if any(
        addr in ipaddress.ip_network(net)
        for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    ):
        return "Documentation / Test-Net"
    if addr.is_private:
        return "Private / Internal"
    if addr.is_reserved or addr.is_multicast:
        return "Reserved"
    return "Public"


def check_ip_reputation(
    ip: str,
    api_key: Optional[str] = None,
    timeout: int = 5,
) -> Dict[str, Any]:
    """Enrich an IP address with local scope info and optional AbuseIPDB reputation."""
    scope = classify_ip_scope(ip)
    resolved_key = api_key or os.environ.get("ABUSEIPDB_API_KEY", "").strip()

    result: Dict[str, Any] = {
        "ip": ip,
        "scope": scope,
        "abuse_confidence": None,
        "country": None,
        "isp": None,
        "source": "Local Classification",
        "status": "OK",
    }

    if scope != "Public":
        result["status"] = f"Skipped external lookup ({scope} IP)"
        return result

    if not resolved_key:
        result["status"] = "No AbuseIPDB API key configured"
        return result

    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Accept": "application/json", "Key": resolved_key},
            params={"ipAddress": ip, "maxAgeInDays": "90"},
            timeout=timeout,
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            result["abuse_confidence"] = data.get("abuseConfidenceScore")
            result["country"] = data.get("countryCode")
            result["isp"] = data.get("isp")
            result["source"] = "AbuseIPDB"
            result["status"] = "Checked"
        else:
            result["status"] = f"API error (HTTP {resp.status_code})"
    except requests.RequestException as exc:
        result["status"] = f"Lookup failed: {exc}"

    return result


def enrich_suspicious_ips(
    ips: List[str],
    api_key: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Run IP classification / threat intel lookup for a list of IPs."""
    return [check_ip_reputation(ip, api_key=api_key) for ip in ips]
