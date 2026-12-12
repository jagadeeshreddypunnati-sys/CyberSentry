"""Version 2.0: Email security alert notifications for high-risk events."""

from __future__ import annotations

import smtplib
from email.message import EmailMessage
from typing import Any, Dict, List


def build_alert_email(
    report_data: Dict[str, Any],
    sender: str,
    recipient: str,
) -> EmailMessage:
    """Construct an EmailMessage summarizing high-risk LogGuard alerts."""
    alerts: List[Dict[str, Any]] = [
        a for a in report_data.get("alerts", []) if a.get("severity") == "HIGH"
    ]
    overall = report_data.get("overall_risk", "LOW")

    msg = EmailMessage()
    msg["Subject"] = f"[LogGuard Alert] Overall Risk: {overall} ({len(alerts)} High-Risk Events)"
    msg["From"] = sender
    msg["To"] = recipient

    lines = [
        "LogGuard Security Monitoring Alert",
        "==================================",
        f"Timestamp: {report_data.get('generated_at', '')}",
        f"Overall Risk: {overall}",
        f"Total Logs Analyzed: {report_data.get('total_entries', 0)}",
        f"High-Risk Alerts: {len(alerts)}",
        "",
        "High-Risk Details:",
    ]
    if not alerts:
        lines.append("- No HIGH severity alerts in this run.")
    else:
        for idx, alert in enumerate(alerts, start=1):
            lines.append(
                f"{idx}. {alert.get('ip')} | {alert.get('detection')} | {alert.get('reason')}"
            )

    lines.append("")
    lines.append("Note: Alerts indicate suspicious patterns for authorized review.")
    msg.set_content("\n".join(lines))
    return msg


def send_email_alert(
    report_data: Dict[str, Any],
    smtp_host: str,
    smtp_port: int,
    sender: str,
    recipient: str,
    username: str = "",
    password: str = "",
    use_tls: bool = True,
    dry_run: bool = True,
) -> Dict[str, Any]:
    """Send (or preview in dry_run mode) an email alert for high-risk findings."""
    msg = build_alert_email(report_data, sender=sender, recipient=recipient)

    if dry_run:
        return {
            "sent": False,
            "dry_run": True,
            "subject": msg["Subject"],
            "preview": msg.get_content(),
            "message": "Dry-run preview generated (no email sent).",
        }

    try:
        with smtplib.SMTP(smtp_host, int(smtp_port), timeout=10) as server:
            if use_tls:
                server.starttls()
            if username and password:
                server.login(username, password)
            server.send_message(msg)
        return {
            "sent": True,
            "dry_run": False,
            "subject": msg["Subject"],
            "message": f"Alert email sent to {recipient}.",
        }
    except Exception as exc:
        return {
            "sent": False,
            "dry_run": False,
            "subject": msg["Subject"],
            "message": f"Failed to send email: {exc}",
        }
