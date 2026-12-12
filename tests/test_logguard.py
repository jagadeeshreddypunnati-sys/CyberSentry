"""Unit and integration tests for LogGuard (Section 9 testing plan)."""

from __future__ import annotations

from analyzer.brute_force import detect_brute_force
from analyzer.parser import parse_log_content
from analyzer.port_scan import detect_port_scans
from analyzer.risk_score import calculate_risk_scores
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
