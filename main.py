"""LogGuard CLI entry point and unified analysis pipeline."""

from __future__ import annotations

import argparse
import os
from typing import Any, Dict, List, Optional

from analyzer.brute_force import detect_brute_force
from analyzer.custom_rules import evaluate_custom_rules
from analyzer.history import save_analysis_history
from analyzer.live_collector import analyze_live_surroundings
from analyzer.ml_anomaly import detect_ml_anomalies
from analyzer.parser import parse_log_content, validate_log_file
from analyzer.pdf_report import save_pdf_report
from analyzer.port_scan import detect_port_scans
from analyzer.predictor import compute_security_posture, enrich_alerts_with_mitre, predict_threat_outcomes
from analyzer.risk_score import (
    calculate_risk_scores,
    format_txt_report,
    generate_report_data,
    save_reports,
)
from analyzer.suspicious_ip import identify_suspicious_ips
from analyzer.web_detection import detect_web_attacks


def run_analysis_from_contents(
    auth_content: Optional[str] = None,
    access_content: Optional[str] = None,
    firewall_content: Optional[str] = None,
    extra_firewall_records: Optional[List[Dict[str, Any]]] = None,
    live_telemetry: Optional[Dict[str, Any]] = None,
    brute_force_threshold: int = 5,
    brute_force_window_minutes: int = 5,
    port_scan_threshold: int = 20,
    port_scan_window_minutes: int = 5,
    save_to_disk: bool = True,
    output_dir: str = "reports",
    record_history: bool = False,
) -> Dict[str, Any]:
    """Run the complete LogGuard analysis pipeline on raw log text contents."""
    auth_parsed = parse_log_content(auth_content, log_type="auth") if auth_content else {
        "records": [], "total_lines": 0, "parsed_count": 0, "malformed_count": 0
    }
    access_parsed = parse_log_content(access_content, log_type="access") if access_content else {
        "records": [], "total_lines": 0, "parsed_count": 0, "malformed_count": 0
    }
    firewall_parsed = parse_log_content(firewall_content, log_type="firewall") if firewall_content else {
        "records": [], "total_lines": 0, "parsed_count": 0, "malformed_count": 0
    }

    auth_records = auth_parsed["records"]
    access_records = access_parsed["records"]
    firewall_records = firewall_parsed["records"] + (extra_firewall_records or [])

    all_ips: List[str] = []
    for rec in auth_records + access_records + firewall_records:
        if rec.get("ip"):
            all_ips.append(str(rec["ip"]))

    unique_ips = len(set(all_ips))
    total_entries = (
        auth_parsed["parsed_count"]
        + access_parsed["parsed_count"]
        + firewall_parsed["parsed_count"]
        + len(extra_firewall_records or [])
    )
    malformed_count = (
        auth_parsed["malformed_count"]
        + access_parsed["malformed_count"]
        + firewall_parsed["malformed_count"]
    )

    bf_result = detect_brute_force(
        auth_records,
        threshold=brute_force_threshold,
        window_minutes=brute_force_window_minutes,
    )
    web_result = detect_web_attacks(access_records)
    ps_result = detect_port_scans(
        firewall_records,
        unique_port_threshold=port_scan_threshold,
        window_minutes=port_scan_window_minutes,
    )

    live_result = analyze_live_surroundings(live_telemetry) if live_telemetry else None
    suspicious_ips = identify_suspicious_ips(bf_result, web_result, ps_result, all_ips)
    risk_result = calculate_risk_scores(
        bf_result, web_result, ps_result, all_ips, live_result=live_result
    )
    report_data = generate_report_data(
        total_entries=total_entries,
        unique_ips=unique_ips,
        brute_force_result=bf_result,
        web_result=web_result,
        port_scan_result=ps_result,
        risk_result=risk_result,
        malformed_count=malformed_count,
        extra_alerts=(live_result or {}).get("alerts", []),
    )
    report_data["alerts"] = enrich_alerts_with_mitre(report_data.get("alerts", []))
    report_data["suspicious_ips"] = suspicious_ips
    report_data["ml_anomalies"] = detect_ml_anomalies(risk_result.get("ip_risks", []))
    report_data["threat_prediction"] = predict_threat_outcomes(report_data)
    report_data["security_posture"] = compute_security_posture(report_data)
    report_data["custom_rule_matches"] = evaluate_custom_rules(
        auth_records + access_records + firewall_records
    )
    report_data["parsed_counts"] = {
        "auth": auth_parsed["parsed_count"],
        "access": access_parsed["parsed_count"],
        "firewall": firewall_parsed["parsed_count"] + len(extra_firewall_records or []),
    }

    report_paths: Dict[str, str] = {}
    if save_to_disk:
        report_paths = save_reports(report_data, output_dir=output_dir)
        report_paths["pdf_path"] = save_pdf_report(report_data, output_dir=output_dir)
        if record_history:
            save_analysis_history(report_data, db_path=os.path.join(output_dir, "history.db"))

    return {
        "report_data": report_data,
        "report_paths": report_paths,
        "auth_records": auth_records,
        "access_records": access_records,
        "firewall_records": firewall_records,
    }


def _read_validated_file(path: Optional[str]) -> Optional[str]:
    if not path or not os.path.exists(path):
        return None
    validate_log_file(path)
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def run_analysis_from_files(
    auth_path: Optional[str] = None,
    access_path: Optional[str] = None,
    firewall_path: Optional[str] = None,
    output_dir: str = "reports",
    record_history: bool = True,
) -> Dict[str, Any]:
    """Read log files from disk and execute the analysis pipeline."""
    auth_content = _read_validated_file(auth_path)
    access_content = _read_validated_file(access_path)
    firewall_content = _read_validated_file(firewall_path)

    return run_analysis_from_contents(
        auth_content=auth_content,
        access_content=access_content,
        firewall_content=firewall_content,
        save_to_disk=True,
        output_dir=output_dir,
        record_history=record_history,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="LogGuard - Security Log Analyzer")
    parser.add_argument("--auth", default="data/auth.log", help="Path to SSH auth.log")
    parser.add_argument("--access", default="data/access.log", help="Path to web access.log")
    parser.add_argument("--firewall", default="data/firewall.log", help="Path to firewall.log")
    parser.add_argument("--output", default="reports", help="Directory to save generated reports")
    args = parser.parse_args()

    result = run_analysis_from_files(
        auth_path=args.auth,
        access_path=args.access,
        firewall_path=args.firewall,
        output_dir=args.output,
        record_history=True,
    )
    print(format_txt_report(result["report_data"]))
    print(f"\nReports saved to: {result['report_paths']}")


if __name__ == "__main__":
    main()
