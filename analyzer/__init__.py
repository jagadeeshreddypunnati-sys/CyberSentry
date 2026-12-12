"""LogGuard analyzer package for parsing logs and detecting security threats."""

from analyzer.parser import (
    detect_log_type,
    parse_log_content,
    parse_log_file,
    validate_log_file,
)
from analyzer.brute_force import detect_brute_force
from analyzer.web_detection import detect_web_attacks
from analyzer.port_scan import detect_port_scans
from analyzer.suspicious_ip import identify_suspicious_ips
from analyzer.risk_score import calculate_risk_scores, generate_report_data

__all__ = [
    "detect_log_type",
    "parse_log_content",
    "parse_log_file",
    "validate_log_file",
    "detect_brute_force",
    "detect_web_attacks",
    "detect_port_scans",
    "identify_suspicious_ips",
    "calculate_risk_scores",
    "generate_report_data",
]
