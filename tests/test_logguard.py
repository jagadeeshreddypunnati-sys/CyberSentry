"""Unit and integration tests for LogGuard v1.0 & v2.0."""

from __future__ import annotations

from analyzer.alerts_notifier import send_email_alert
from analyzer.brute_force import detect_brute_force
from analyzer.custom_rules import evaluate_custom_rules
from analyzer.history import (
    get_alert_history,
    get_analysis_history,
    get_ip_policies,
    save_analysis_history,
    set_ip_policy,
)
from analyzer.live_collector import collect_live_network_telemetry
from analyzer.ml_anomaly import detect_ml_anomalies
from analyzer.parser import parse_log_content
from analyzer.pdf_report import generate_pdf_bytes
from analyzer.port_scan import detect_port_scans
from analyzer.predictor import compute_security_posture, enrich_alerts_with_mitre, predict_threat_outcomes
from analyzer.risk_score import calculate_risk_scores
from analyzer.soar_playbook import build_soar_playbook_scripts, generate_mitigation_commands
from analyzer.threat_intel import check_ip_reputation, classify_ip_scope
from analyzer.web_detection import detect_web_attacks
from main import run_analysis_from_contents


def test_normal_ssh_logs_no_high_risk():
    content = "\n".join(
        [
            "Dec 12 10:00:05 server sshd[1021]: Accepted password for alice from 192.168.1.20 port 49122 ssh2",
            "Dec 12 10:02:11 server sshd[1025]: Failed password for alice from 192.168.1.20 port 49125 ssh2",
            "Dec 12 10:02:45 server sshd[1025]: Accepted password for alice from 192.168.1.20 port 49126 ssh2",
        ]
    )
    parsed = parse_log_content(content, log_type="auth")
    assert parsed["parsed_count"] == 3
    bf = detect_brute_force(parsed["records"])
    assert bf["alerts"] == []
    risk = calculate_risk_scores(bf, {"alerts": [], "suspicious_by_ip": {}}, {"alerts": [], "ports_by_ip": {}}, ["192.168.1.20"])
    assert risk["overall_risk"] == "LOW"


def test_ten_failed_logins_in_five_minutes_triggers_brute_force():
    lines = [
        f"Dec 12 10:20:{i:02d} server sshd[12{i:02d}]: Failed password for root from 192.168.1.30 port {6000 + i} ssh2"
        for i in range(10)
    ]
    parsed = parse_log_content("\n".join(lines), log_type="auth")
    bf = detect_brute_force(parsed["records"], threshold=5, window_minutes=5)
    assert len(bf["alerts"]) == 1
    assert bf["alerts"][0]["ip"] == "192.168.1.30"
    assert bf["alerts"][0]["failed_attempts"] == 10
    assert bf["alerts"][0]["severity"] == "HIGH"


def test_repeated_suspicious_web_requests_and_normal_traffic_not_flagged():
    normal_lines = [
        f'192.168.1.20 - - [12/Dec/2026:10:01:{i:02d} +0000] "GET /page{i} HTTP/1.1" 200 1024 "-" "Mozilla/5.0"'
        for i in range(15)
    ]
    attack_lines = [
        '192.168.1.10 - - [12/Dec/2026:10:18:30 +0000] "GET /admin.php?id=1 OR 1=1 HTTP/1.1" 404 512 "-" "sqlmap"',
        '192.168.1.10 - - [12/Dec/2026:10:18:35 +0000] "GET /../../etc/passwd HTTP/1.1" 400 320 "-" "curl"',
        '192.168.1.10 - - [12/Dec/2026:10:18:40 +0000] "GET /.env HTTP/1.1" 404 512 "-" "curl"',
        '192.168.1.10 - - [12/Dec/2026:10:18:45 +0000] "GET /wp-login.php HTTP/1.1" 404 512 "-" "curl"',
        '192.168.1.10 - - [12/Dec/2026:10:18:50 +0000] "GET /phpmyadmin HTTP/1.1" 404 512 "-" "curl"',
    ]
    parsed = parse_log_content("\n".join(normal_lines + attack_lines), log_type="access")
    web = detect_web_attacks(parsed["records"])
    flagged_ips = {a["ip"] for a in web["alerts"]}
    assert "192.168.1.10" in flagged_ips
    assert "192.168.1.20" not in flagged_ips


def test_twenty_five_unique_ports_triggers_port_scan():
    lines = [
        f"Dec 12 10:21:{i:02d} fw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=192.168.1.40 DST=10.0.0.5 PROTO=TCP SPT={50000 + i} DPT={20 + i}"
        for i in range(25)
    ]
    parsed = parse_log_content("\n".join(lines), log_type="firewall")
    ps = detect_port_scans(parsed["records"], unique_port_threshold=20, window_minutes=5)
    assert len(ps["alerts"]) == 1
    assert ps["alerts"][0]["ip"] == "192.168.1.40"
    assert ps["alerts"][0]["unique_ports"] == 25


def test_empty_log_file_handled_gracefully():
    parsed = parse_log_content("", log_type="auth")
    assert parsed["parsed_count"] == 0
    assert parsed["malformed_count"] == 0
    result = run_analysis_from_contents(auth_content="", save_to_disk=False)
    assert result["report_data"]["total_entries"] == 0
    assert result["report_data"]["overall_risk"] == "LOW"


def test_malformed_log_entries_skipped_and_counted():
    content = "\n".join(
        [
            "this is not a valid log line",
            "another malformed entry 12345",
            "Dec 12 10:00:05 server sshd[1021]: Accepted password for alice from 192.168.1.20 port 49122 ssh2",
        ]
    )
    parsed = parse_log_content(content, log_type="auth")
    assert parsed["parsed_count"] == 1
    assert parsed["malformed_count"] == 2


def test_end_to_end_pipeline_and_reports(tmp_path):
    auth = "\n".join(
        [
            f"Dec 12 10:20:{i:02d} server sshd[12{i:02d}]: Failed password for root from 192.168.1.30 port {6000 + i} ssh2"
            for i in range(6)
        ]
    )
    fw = "\n".join(
        [
            f"Dec 12 10:21:{i:02d} fw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=192.168.1.30 DST=10.0.0.5 PROTO=TCP SPT={50000 + i} DPT={20 + i}"
            for i in range(22)
        ]
    )
    out_dir = str(tmp_path / "reports")
    res = run_analysis_from_contents(
        auth_content=auth,
        firewall_content=fw,
        save_to_disk=True,
        output_dir=out_dir,
    )
    assert res["report_data"]["overall_risk"] == "HIGH"
    assert (tmp_path / "reports" / "security_report.txt").exists()
    assert (tmp_path / "reports" / "security_report.csv").exists()
    assert (tmp_path / "reports" / "security_report.pdf").exists()


def test_pdf_bytes_valid():
    sample_report = {
        "generated_at": "2026-12-12 12:00:00",
        "overall_risk": "HIGH",
        "total_entries": 10,
        "unique_ips": 2,
        "malformed_count": 0,
        "failed_login_attempts": 8,
        "brute_force_events": 1,
        "suspicious_web_requests": 0,
        "port_scan_events": 0,
        "alerts": [
            {"severity": "HIGH", "ip": "192.168.1.30", "detection": "Brute Force", "reason": "8 failed logins"}
        ],
        "ip_risks": [
            {"ip": "192.168.1.30", "risk_level": "HIGH", "risk_score": 40, "factors": "Brute-force"}
        ],
    }
    pdf_bytes = generate_pdf_bytes(sample_report)
    assert pdf_bytes.startswith(b"%PDF-")


def test_ml_anomaly_detection_flags_outlier():
    ip_risks = [
        {"ip": "192.168.1.1", "failed_attempts": 0, "suspicious_requests": 0, "unique_ports": 1},
        {"ip": "192.168.1.2", "failed_attempts": 1, "suspicious_requests": 0, "unique_ports": 1},
        {"ip": "192.168.1.3", "failed_attempts": 0, "suspicious_requests": 0, "unique_ports": 2},
        {"ip": "192.168.1.4", "failed_attempts": 1, "suspicious_requests": 0, "unique_ports": 1},
        {"ip": "192.168.1.99", "failed_attempts": 45, "suspicious_requests": 20, "unique_ports": 50},
    ]
    anomalies = detect_ml_anomalies(ip_risks)
    flagged = {a["ip"] for a in anomalies}
    assert "192.168.1.99" in flagged


def test_threat_intel_ip_classification():
    assert classify_ip_scope("192.168.1.10") == "Private / Internal"
    assert classify_ip_scope("127.0.0.1") == "Loopback"
    assert classify_ip_scope("203.0.113.45") == "Documentation / Test-Net"
    assert classify_ip_scope("8.8.8.8") == "Public"
    rep = check_ip_reputation("192.168.1.10")
    assert rep["scope"] == "Private / Internal"


def test_email_alert_dry_run_and_sqlite_history(tmp_path):
    report_data = {
        "generated_at": "2026-12-12 12:00:00",
        "total_entries": 50,
        "unique_ips": 5,
        "failed_login_attempts": 15,
        "brute_force_events": 1,
        "suspicious_web_requests": 2,
        "port_scan_events": 1,
        "overall_risk": "HIGH",
        "alerts": [
            {"ip": "192.168.1.30", "detection": "Port Scan", "severity": "HIGH", "reason": "24 ports"}
        ],
    }
    email_res = send_email_alert(
        report_data,
        smtp_host="smtp.example.com",
        smtp_port=587,
        sender="logguard@example.com",
        recipient="soc@example.com",
        dry_run=True,
    )
    assert email_res["dry_run"] is True
    assert "192.168.1.30" in email_res["preview"]

    db_file = str(tmp_path / "history.db")
    save_analysis_history(report_data, db_path=db_file)
    assert len(get_analysis_history(db_path=db_file)) == 1
    assert len(get_alert_history(db_path=db_file)) == 1


def test_xss_command_injection_and_scanner_ua_detection():
    lines = [
        '198.51.100.77 - - [12/Dec/2026:11:00:01 +0000] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
        '198.51.100.77 - - [12/Dec/2026:11:00:05 +0000] "GET /ping?host=127.0.0.1;whoami HTTP/1.1" 400 320 "-" "nikto/2.1.6"',
    ]
    parsed = parse_log_content("\n".join(lines), log_type="access")
    web = detect_web_attacks(parsed["records"])
    assert len(web["alerts"]) == 1
    reason = web["alerts"][0]["reason"]
    assert "XSS" in reason
    assert "command injection" in reason
    assert "scanner user-agent" in reason


def test_live_network_telemetry_collector():
    telemetry = collect_live_network_telemetry(max_connections=25)
    assert "hostname" in telemetry
    assert "cpu_percent" in telemetry
    assert isinstance(telemetry["connections"], list)
    assert isinstance(telemetry["firewall_records"], list)


def test_mitre_enrichment_and_threat_prediction():
    sample_alerts = [
        {"ip": "192.168.1.30", "detection": "Brute Force", "severity": "HIGH", "reason": "10 failed logins"}
    ]
    enriched = enrich_alerts_with_mitre(sample_alerts)
    assert enriched[0]["mitre_id"] == "T1110"
    assert enriched[0]["mitre_tactic"] == "Credential Access"

    report_data = {
        "ip_risks": [
            {
                "ip": "192.168.1.30",
                "risk_score": 80,
                "failed_attempts": 10,
                "suspicious_requests": 0,
                "unique_ports": 24,
            }
        ],
        "ml_anomalies": [{"ip": "192.168.1.30", "anomaly_score": 0.25}],
    }
    pred = predict_threat_outcomes(report_data)
    assert pred["max_escalation_probability"] >= 75
    assert pred["ip_predictions"][0]["attack_stage"] == "Multi-Vector Escalation"


def test_soar_playbooks_and_ip_policy(tmp_path):
    cmds = generate_mitigation_commands("192.168.1.30")
    assert "ufw" in cmds["linux_ufw"]
    assert "New-NetFirewallRule" in cmds["windows_powershell"]

    scripts = build_soar_playbook_scripts(
        [{"ip": "192.168.1.30", "escalation_probability": 85}],
        min_probability=45,
    )
    assert "192.168.1.30" in scripts["bash_script"]
    assert "192.168.1.30" in scripts["powershell_script"]

    db_file = str(tmp_path / "policy.db")
    set_ip_policy("192.168.1.30", "BLOCKED", "Brute force", db_path=db_file)
    policies = get_ip_policies(db_path=db_file)
    assert len(policies) == 1
    assert policies[0]["status"] == "BLOCKED"


def test_sigma_custom_rules_and_security_posture():
    records = [
        {"log_type": "auth", "ip": "192.168.1.10", "username": "root", "timestamp": "2026-12-12 10:00:00"}
    ]
    matches = evaluate_custom_rules(records)
    assert len(matches) == 1
    assert matches[0]["rule_id"] == "LG-001"

    posture = compute_security_posture(
        {
            "alerts": [{"severity": "HIGH"}, {"severity": "MEDIUM"}],
            "ml_anomalies": [{"ip": "192.168.1.10"}],
        }
    )
    assert 0 <= posture["posture_score"] <= 100
    assert posture["posture_grade"] in {"A+", "A", "B", "C", "D", "F"}


def test_analyze_live_surroundings_accuracy():
    from analyzer.live_collector import analyze_live_surroundings

    mock_telemetry = {
        "captured_at": "2026-12-12 15:30:00",
        "hostname": "test-host",
        "exposed_listening_ports": [135, 445],
        "connections": [
            {
                "process": "chrome.exe",
                "remote_ip": "18.164.212.175",
                "remote_port": 443,
            },
            {
                "process": "suspicious.exe",
                "remote_ip": "203.0.113.88",
                "remote_port": 4444,
            },
        ],
    }
    res = analyze_live_surroundings(mock_telemetry)
    detections = {a["detection"] for a in res["alerts"]}
    assert "Exposed Listening Service" in detections
    assert "Non-Standard Remote Port" in detections
    assert res["unique_remote_ips"] == 2
