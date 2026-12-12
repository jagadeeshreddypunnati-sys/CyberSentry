"""Module 4 & 5: Risk scoring, classification, and TXT/CSV report generation."""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any, Dict, List

import pandas as pd


def classify_score(score: int) -> str:
    """Classify numeric risk score into HIGH, MEDIUM, or LOW."""
    if score >= 70:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


def calculate_risk_scores(
    brute_force_result: Dict[str, Any],
    web_result: Dict[str, Any],
    port_scan_result: Dict[str, Any],
    all_ips: List[str],
    live_result: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    """Calculate per-IP and overall risk scores without double-counting related events."""
    bf_alerts = {a["ip"]: a for a in brute_force_result.get("alerts", [])}
    web_alerts = {a["ip"]: a for a in web_result.get("alerts", [])}
    ps_alerts = {a["ip"]: a for a in port_scan_result.get("alerts", [])}
    live_alerts_by_ip = {a["ip"]: a for a in (live_result or {}).get("alerts", [])}

    failed_by_ip = brute_force_result.get("failed_by_ip", {})
    suspicious_web_by_ip = web_result.get("suspicious_by_ip", {})
    ports_by_ip = port_scan_result.get("ports_by_ip", {})

    merged_ips = sorted(set(all_ips) | set(live_alerts_by_ip.keys()))
    ip_risks: List[Dict[str, Any]] = []
    highest_score = 0

    for ip in merged_ips:
        score = 0
        factors: List[str] = []

        failed_attempts = int(failed_by_ip.get(ip, 0))
        suspicious_requests = int(suspicious_web_by_ip.get(ip, 0))
        unique_ports = int(ports_by_ip.get(ip, 0))

        # SSH Brute-force scoring (mutually exclusive tiers to avoid double counting)
        if ip in bf_alerts or failed_attempts >= 5:
            score += 40
            factors.append(f"Brute-force threshold exceeded ({failed_attempts} failed logins: +40)")
        elif failed_attempts >= 3:
            score += 15
            factors.append(f"Moderate failed logins ({failed_attempts}: +15)")

        # Firewall Port-scan scoring
        if ip in ps_alerts or unique_ports >= 20:
            score += 40
            factors.append(f"Port scan activity ({unique_ports} unique ports: +40)")

        # Web attack scoring (mutually exclusive tiers to avoid double counting)
        if suspicious_requests >= 5:
            score += 30
            factors.append(f"Repeated suspicious web requests ({suspicious_requests}: +30)")
        elif ip in web_alerts:
            score += 20
            factors.append(f"Suspicious web pattern ({suspicious_requests} hits: +20)")

        # Live host & network telemetry scoring
        if ip in live_alerts_by_ip:
            sev = live_alerts_by_ip[ip].get("severity", "LOW")
            pts = 40 if sev == "HIGH" else (30 if sev == "MEDIUM" else 15)
            score += pts
            factors.append(f"{live_alerts_by_ip[ip].get('detection', 'Live telemetry')}: +{pts}")

        level = classify_score(score)
        highest_score = max(highest_score, score)

        ip_risks.append(
            {
                "ip": ip,
                "risk_score": score,
                "risk_level": level,
                "failed_attempts": failed_attempts,
                "suspicious_requests": suspicious_requests,
                "unique_ports": unique_ports,
                "factors": "; ".join(factors) if factors else "Normal activity",
            }
        )

    ip_risks.sort(key=lambda r: r["risk_score"], reverse=True)
    overall_risk = classify_score(highest_score)

    return {
        "overall_risk": overall_risk,
        "highest_score": highest_score,
        "ip_risks": ip_risks,
    }


def generate_report_data(
    total_entries: int,
    unique_ips: int,
    brute_force_result: Dict[str, Any],
    web_result: Dict[str, Any],
    port_scan_result: Dict[str, Any],
    risk_result: Dict[str, Any],
    malformed_count: int = 0,
    extra_alerts: List[Dict[str, Any]] | None = None,
) -> Dict[str, Any]:
    """Build consolidated report dictionary for TXT, CSV, and dashboard rendering."""
    all_alerts = (
        brute_force_result.get("alerts", [])
        + web_result.get("alerts", [])
        + port_scan_result.get("alerts", [])
        + (extra_alerts or [])
    )
    severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    all_alerts.sort(key=lambda a: severity_order.get(a.get("severity", "LOW"), 3))

    return {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_entries": total_entries,
        "unique_ips": unique_ips,
        "malformed_count": malformed_count,
        "failed_login_attempts": brute_force_result.get("total_failed_attempts", 0),
        "brute_force_events": len(brute_force_result.get("alerts", [])),
        "suspicious_web_requests": web_result.get("total_suspicious_requests", 0),
        "port_scan_events": len(port_scan_result.get("alerts", [])),
        "overall_risk": risk_result.get("overall_risk", "LOW"),
        "alerts": all_alerts,
        "ip_risks": risk_result.get("ip_risks", []),
    }


def format_txt_report(report_data: Dict[str, Any]) -> str:
    """Format report_data into a human-readable TXT security report."""
    lines = [
        "================================",
        "       LOGGUARD SECURITY REPORT",
        "================================",
        f"Analysis Timestamp: {report_data['generated_at']}",
        "",
        f"Total Log Entries: {report_data['total_entries']}",
        f"Unique IP Addresses: {report_data['unique_ips']}",
        f"Malformed/Skipped Lines: {report_data['malformed_count']}",
        f"Failed Login Attempts: {report_data['failed_login_attempts']}",
        f"Possible Brute Force Attacks: {report_data['brute_force_events']}",
        f"Suspicious Web Requests: {report_data['suspicious_web_requests']}",
        f"Possible Port Scans: {report_data['port_scan_events']}",
        f"Overall Risk: {report_data['overall_risk']}",
        "",
        "--------------------------------",
        "DETECTED SECURITY ALERTS",
        "--------------------------------",
    ]

    alerts = report_data.get("alerts", [])
    if not alerts:
        lines.append("No suspicious activity detected.")
    else:
        for idx, alert in enumerate(alerts, start=1):
            lines.append(
                f"{idx}. [{alert.get('severity', 'LOW')}] {alert.get('ip')} - "
                f"{alert.get('detection')}: {alert.get('reason')}"
            )

    lines.extend(
        [
            "",
            "--------------------------------",
            "IP RISK SUMMARY",
            "--------------------------------",
        ]
    )
    for ip_row in report_data.get("ip_risks", []):
        if ip_row["risk_score"] > 0:
            lines.append(
                f"- {ip_row['ip']} | Risk: {ip_row['risk_level']} (Score: {ip_row['risk_score']}) | "
                f"{ip_row['factors']}"
            )

    lines.extend(
        [
            "",
            "================================",
            "Analysis Completed",
            "================================",
        ]
    )
    return "\n".join(lines)


def save_reports(
    report_data: Dict[str, Any],
    output_dir: str = "reports",
) -> Dict[str, str]:
    """Save TXT and CSV security reports to disk and return their file paths."""
    os.makedirs(output_dir, exist_ok=True)
    txt_path = os.path.join(output_dir, "security_report.txt")
    csv_path = os.path.join(output_dir, "security_report.csv")

    txt_content = format_txt_report(report_data)
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(txt_content)

    ip_risks = report_data.get("ip_risks", [])
    df = pd.DataFrame(ip_risks) if ip_risks else pd.DataFrame(
        columns=["ip", "risk_score", "risk_level", "failed_attempts", "suspicious_requests", "unique_ports", "factors"]
    )
    df.to_csv(csv_path, index=False)

    return {"txt_path": txt_path, "csv_path": csv_path}
