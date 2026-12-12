"""LogGuard analyzer package for parsing logs and detecting security threats."""

from analyzer.alerts_notifier import build_alert_email, send_email_alert
from analyzer.brute_force import detect_brute_force
from analyzer.custom_rules import DEFAULT_SIGMA_RULES, evaluate_custom_rules
from analyzer.history import (
    get_alert_history,
    get_analysis_history,
    get_ip_policies,
    save_analysis_history,
    set_ip_policy,
)
from analyzer.live_collector import (
    analyze_live_surroundings,
    collect_live_network_telemetry,
    tail_log_file,
)
from analyzer.ml_anomaly import detect_ml_anomalies
from analyzer.parser import (
    detect_log_type,
    parse_log_content,
    parse_log_file,
    validate_log_file,
)
from analyzer.pdf_report import generate_pdf_bytes, save_pdf_report
from analyzer.port_scan import detect_port_scans
from analyzer.predictor import compute_security_posture, enrich_alerts_with_mitre, predict_threat_outcomes
from analyzer.risk_score import calculate_risk_scores, generate_report_data
from analyzer.soar_playbook import build_soar_playbook_scripts, generate_mitigation_commands
from analyzer.suspicious_ip import identify_suspicious_ips
from analyzer.threat_intel import check_ip_reputation, classify_ip_scope, enrich_suspicious_ips
from analyzer.web_detection import detect_web_attacks

__all__ = [
    "build_alert_email",
    "send_email_alert",
    "detect_brute_force",
    "get_alert_history",
    "get_analysis_history",
    "save_analysis_history",
    "detect_ml_anomalies",
    "detect_log_type",
    "parse_log_content",
    "parse_log_file",
    "validate_log_file",
    "generate_pdf_bytes",
    "save_pdf_report",
    "detect_port_scans",
    "calculate_risk_scores",
    "generate_report_data",
    "identify_suspicious_ips",
    "check_ip_reputation",
    "classify_ip_scope",
    "enrich_suspicious_ips",
    "detect_web_attacks",
]
