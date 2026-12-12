"""Version 4.0: Sigma-inspired custom detection rule engine."""

from __future__ import annotations

import re
from typing import Any, Dict, List

DEFAULT_SIGMA_RULES: List[Dict[str, Any]] = [
    {
        "id": "LG-001",
        "title": "Root SSH Login Attempt",
        "log_type": "auth",
        "field": "username",
        "pattern": r"^root$",
        "severity": "HIGH",
        "mitre_id": "T1078",
        "enabled": True,
    },
    {
        "id": "LG-002",
        "title": "Sensitive Environment File Probe",
        "log_type": "access",
        "field": "path",
        "pattern": r"\.env|\.git|config\.bak",
        "severity": "HIGH",
        "mitre_id": "T1552",
        "enabled": True,
    },
    {
        "id": "LG-003",
        "title": "Insecure Legacy Port Probe (Telnet/FTP)",
        "log_type": "firewall",
        "field": "dst_port",
        "pattern": r"^(21|23)$",
        "severity": "MEDIUM",
        "mitre_id": "T1046",
        "enabled": True,
    },
]


def evaluate_custom_rules(
    records: List[Dict[str, Any]],
    rules: List[Dict[str, Any]] | None = None,
) -> List[Dict[str, Any]]:
    """Evaluate Sigma-inspired regex rules against parsed log records."""
    active_rules = [r for r in (rules if rules is not None else DEFAULT_SIGMA_RULES) if r.get("enabled", True)]
    matches: List[Dict[str, Any]] = []

    for rule in active_rules:
        try:
            compiled = re.compile(str(rule["pattern"]), re.IGNORECASE)
        except re.error:
            continue

        target_type = rule.get("log_type", "any")
        field = rule.get("field", "raw")

        for rec in records:
            if target_type != "any" and rec.get("log_type") != target_type:
                continue
            val = str(rec.get(field, ""))
            if compiled.search(val):
                matches.append(
                    {
                        "rule_id": rule.get("id", "CUSTOM"),
                        "title": rule.get("title", "Custom Rule Match"),
                        "severity": rule.get("severity", "MEDIUM"),
                        "mitre_id": rule.get("mitre_id", "T1595"),
                        "ip": rec.get("ip", ""),
                        "log_type": rec.get("log_type", ""),
                        "matched_value": val,
                        "timestamp": str(rec.get("timestamp", "")),
                    }
                )

    return matches
