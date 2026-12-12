"""Version 2.0: PDF security report generation using fpdf2."""

from __future__ import annotations

import os
from typing import Any, Dict

from fpdf import FPDF
from fpdf.enums import XPos, YPos


def _safe_text(value: Any) -> str:
    """Sanitize text for built-in PDF core fonts (latin-1 compatible)."""
    return str(value).encode("latin-1", errors="replace").decode("latin-1")


def generate_pdf_bytes(report_data: Dict[str, Any]) -> bytes:
    """Build a formatted PDF security report and return it as bytes."""
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Title Banner
    pdf.set_fill_color(11, 17, 32)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(
        0,
        14,
        "LOGGUARD SECURITY REPORT",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
        align="C",
        fill=True,
    )

    pdf.set_text_color(80, 80, 80)
    pdf.set_font("Helvetica", "", 10)
    pdf.ln(3)
    pdf.cell(
        0,
        6,
        _safe_text(f"Generated: {report_data.get('generated_at', '')}"),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
        align="C",
    )
    pdf.ln(5)

    # Summary Metrics
    pdf.set_text_color(15, 23, 42)
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 8, "Executive Summary", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_draw_color(200, 200, 200)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(3)

    summary_rows = [
        ("Overall Risk Level", report_data.get("overall_risk", "LOW")),
        ("Total Log Entries Analyzed", str(report_data.get("total_entries", 0))),
        ("Unique IP Addresses", str(report_data.get("unique_ips", 0))),
        ("Malformed / Skipped Lines", str(report_data.get("malformed_count", 0))),
        ("Failed Login Attempts", str(report_data.get("failed_login_attempts", 0))),
        ("Possible Brute Force Attacks", str(report_data.get("brute_force_events", 0))),
        ("Suspicious Web Requests", str(report_data.get("suspicious_web_requests", 0))),
        ("Possible Port Scans", str(report_data.get("port_scan_events", 0))),
    ]

    for label, val in summary_rows:
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(75, 7, _safe_text(label), border=1)
        pdf.set_font("Helvetica", "", 10)
        pdf.cell(0, 7, _safe_text(val), border=1, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.ln(6)

    # Detected Security Alerts
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 8, "Detected Security Alerts", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(3)

    alerts = report_data.get("alerts", [])
    pdf.set_font("Helvetica", "", 9)
    if not alerts:
        pdf.cell(0, 7, "No suspicious activity detected.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    else:
        for idx, alert in enumerate(alerts, start=1):
            line = (
                f"{idx}. [{alert.get('severity', 'LOW')}] {alert.get('ip', '')} - "
                f"{alert.get('detection', '')}: {alert.get('reason', '')}"
            )
            pdf.multi_cell(0, 6, _safe_text(line))
            pdf.ln(1)

    pdf.ln(4)

    # IP Risk Summary
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 8, "IP Risk Classification Summary", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 9)
    pdf.cell(38, 7, "IP Address", border=1)
    pdf.cell(22, 7, "Risk", border=1)
    pdf.cell(18, 7, "Score", border=1)
    pdf.cell(0, 7, "Factors", border=1, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_font("Helvetica", "", 8)
    for row in report_data.get("ip_risks", []):
        factors = _safe_text(row.get("factors", ""))
        if len(factors) > 75:
            factors = factors[:72] + "..."
        pdf.cell(38, 6, _safe_text(row.get("ip", "")), border=1)
        pdf.cell(22, 6, _safe_text(row.get("risk_level", "LOW")), border=1)
        pdf.cell(18, 6, _safe_text(row.get("risk_score", 0)), border=1)
        pdf.cell(0, 6, factors, border=1, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.ln(6)
    pdf.set_font("Helvetica", "I", 8)
    pdf.set_text_color(100, 100, 100)
    pdf.multi_cell(
        0,
        5,
        "Disclaimer: LogGuard is intended strictly for educational and authorized cybersecurity monitoring. "
        "Detected alerts indicate suspicious patterns and do not prove that an attack succeeded.",
    )

    return bytes(pdf.output())


def save_pdf_report(report_data: Dict[str, Any], output_dir: str = "reports") -> str:
    """Write security_report.pdf to output_dir and return its path."""
    os.makedirs(output_dir, exist_ok=True)
    pdf_path = os.path.join(output_dir, "security_report.pdf")
    pdf_bytes = generate_pdf_bytes(report_data)
    with open(pdf_path, "wb") as f:
        f.write(pdf_bytes)
    return pdf_path
