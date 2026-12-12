"""Version 3.0: Predictive Threat Outcome & MITRE ATT&CK Mapping Engine."""

from __future__ import annotations

from typing import Any, Dict, List

MITRE_MAPPING = {
    "Brute Force": {
        "mitre_id": "T1110",
        "tactic": "Credential Access",
        "technique": "Brute Force",
    },
    "Suspicious Web Activity": {
        "mitre_id": "T1190",
        "tactic": "Initial Access",
        "technique": "Exploit Public-Facing Application",
    },
    "Port Scan": {
        "mitre_id": "T1046",
        "tactic": "Discovery",
        "technique": "Network Service Discovery",
    },
}


def enrich_alerts_with_mitre(alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Attach MITRE ATT&CK Tactic and Technique IDs to each alert."""
    enriched: List[Dict[str, Any]] = []
    for alert in alerts:
        item = dict(alert)
        meta = MITRE_MAPPING.get(
            item.get("detection", ""),
            {"mitre_id": "T1595", "tactic": "Reconnaissance", "technique": "Active Scanning"},
        )
        item["mitre_id"] = meta["mitre_id"]
        item["mitre_tactic"] = meta["tactic"]
        item["mitre_technique"] = meta["technique"]
        enriched.append(item)
    return enriched


def predict_threat_outcomes(
    report_data: Dict[str, Any],
) -> Dict[str, Any]:
    """Predict likely attack progression, escalation probability, and mitigations.

    Combines rule-based severity, multi-vector correlation, and ML anomaly signals
    (inspired by Elastic SIEM / Wazuh / Fail2Ban / CrowdSec workflows).
    """
    ip_risks = report_data.get("ip_risks", [])
    ml_anomalies = {a["ip"]: a for a in report_data.get("ml_anomalies", [])}

    ip_predictions: List[Dict[str, Any]] = []
    max_probability = 0

    for row in ip_risks:
        ip = row["ip"]
        score = int(row.get("risk_score", 0))
        failed = int(row.get("failed_attempts", 0))
        web_hits = int(row.get("suspicious_requests", 0))
        ports = int(row.get("unique_ports", 0))
        is_ml_outlier = ip in ml_anomalies

        vectors = sum([failed >= 5, web_hits >= 1, ports >= 20])
        if score == 0 and not is_ml_outlier:
            continue

        # Calculate escalation probability (0-98%)
        prob = min(98, int(score * 0.85 + (15 if vectors >= 2 else 0) + (10 if is_ml_outlier else 0)))
        max_probability = max(max_probability, prob)

        if vectors >= 2:
            stage = "Multi-Vector Escalation"
            predicted_outcome = (
                "High likelihood of coordinated intrusion attempt (reconnaissance + credential/app attack)."
            )
            action = f"Immediate block recommended: `ufw deny from {ip}` / isolate host."
        elif failed >= 5:
            stage = "Credential Access"
            predicted_outcome = (
                "Continued password spraying; risk of account compromise if weak credentials exist."
            )
            action = f"Apply Fail2Ban jail / rate-limit SSH & disable password auth for {ip}."
        elif ports >= 20:
            stage = "Discovery / Reconnaissance"
            predicted_outcome = (
                "Attacker is mapping open services; likely follow-up exploit targeting discovered ports."
            )
            action = f"Drop inbound traffic from {ip} and close unused listening ports."
        elif web_hits >= 1:
            stage = "Initial Access / App Probing"
            predicted_outcome = (
                "Automated vulnerability scanning or payload probing; risk of data exposure if unpatched."
            )
            action = f"Enable WAF rules, sanitize query inputs, and rate-limit {ip}."
        elif ip.startswith("0.0.0.0:"):
            stage = "Exposed Attack Surface"
            predicted_outcome = (
                "Service is bound to all network interfaces and discoverable by local/external scanners."
            )
            action = f"Restrict port {ip.split(':')[-1]} to localhost or trusted IPs via firewall."
        else:
            stage = "Network / Behavioral Anomaly"
            predicted_outcome = "Unusual network connection or traffic pattern flagged by live telemetry / ML."
            action = f"Inspect process and remote endpoint activity for {ip}."

        ip_predictions.append(
            {
                "ip": ip,
                "escalation_probability": prob,
                "attack_stage": stage,
                "predicted_outcome": predicted_outcome,
                "recommended_action": action,
                "ml_outlier": is_ml_outlier,
            }
        )

    ip_predictions.sort(key=lambda p: p["escalation_probability"], reverse=True)

    if max_probability >= 75:
        overall_forecast = "CRITICAL — Active high-probability threat progression detected."
    elif max_probability >= 45:
        overall_forecast = "ELEVATED — Suspicious probing likely to escalate without mitigation."
    elif max_probability > 0:
        overall_forecast = "GUARDED — Low-level anomalies observed; continue monitoring."
    else:
        overall_forecast = "NORMAL — No imminent threat escalation predicted."

    return {
        "max_escalation_probability": max_probability,
        "overall_forecast": overall_forecast,
        "ip_predictions": ip_predictions,
    }


def compute_security_posture(report_data: Dict[str, Any]) -> Dict[str, Any]:
    """Calculate an overall 0-100 Security Posture Score and Letter Grade (A+ to F)."""
    alerts = report_data.get("alerts", [])
    high_count = sum(1 for a in alerts if a.get("severity") == "HIGH")
    med_count = sum(1 for a in alerts if a.get("severity") == "MEDIUM")
    low_count = sum(1 for a in alerts if a.get("severity") == "LOW")
    ml_count = len(report_data.get("ml_anomalies", []))

    penalty = high_count * 18 + med_count * 8 + low_count * 3 + ml_count * 5
    score = max(5, min(100, 100 - penalty))

    if score >= 95:
        grade = "A+"
    elif score >= 85:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return {"posture_score": score, "posture_grade": grade}
