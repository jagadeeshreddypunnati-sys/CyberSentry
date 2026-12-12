# LogGuard — Python-Based Security Log Analyzer

## Introduction
**LogGuard** is a beginner-friendly cybersecurity log analysis and threat detection tool built in Python. It acts as a lightweight Mini-SIEM that reads SSH authentication, web server access, and firewall logs to identify suspicious patterns, classify security risks, generate TXT/CSV reports, and visualize findings in an interactive Streamlit dashboard.

## Problem Statement
Servers generate thousands of log lines every day across authentication services, web servers, and firewalls. Manually inspecting raw logs to spot brute-force attacks, web probing, or port scans is slow and error-prone.

## Project Objectives
- Parse raw SSH (`auth.log`), web (`access.log`), and firewall (`firewall.log`) log files into structured records.
- Detect possible brute-force login attempts using sliding time windows.
- Identify suspicious web request patterns (SQLi-like payloads, directory traversal, sensitive paths, excessive HTTP 404s, repeated login hits).
- Detect possible port-scanning activity from firewall connection logs.
- Classify IP addresses and overall risk into `LOW`, `MEDIUM`, and `HIGH` levels.
- Export automated `TXT` and `CSV` security reports and visualize results in a dark-themed Streamlit dashboard.

## Technologies Used
- **Python 3** — Core language
- **Pandas** — Structured log analysis and CSV export
- **Regex (`re`)** — Log parsing and web attack pattern matching
- **Streamlit** — Interactive web dashboard
- **Plotly** — Interactive dark-mode charts
- **SQLite** — Optional analysis history persistence
- **Pytest** — Automated unit and integration testing

## System Architecture
1. **Log File Input / Upload** (`auth.log`, `access.log`, `firewall.log`)
2. **Log Parser** (`analyzer/parser.py`) — Validates, reads, and extracts timestamps, IPs, ports, and events
3. **Threat Detection Engine**:
   - `analyzer/brute_force.py` — Sliding-window failed SSH login detection
   - `analyzer/web_detection.py` — Suspicious HTTP request pattern detection
   - `analyzer/port_scan.py` — Unique destination port-scan detection
   - `analyzer/suspicious_ip.py` — Cross-log suspicious IP correlation
4. **Risk Classification & Reporting** (`analyzer/risk_score.py`) — Rule-based scoring (`LOW`, `MEDIUM`, `HIGH`) and TXT/CSV export
5. **Interactive Dashboard** (`app.py`) — Streamlit + Plotly dark cybersecurity UI

## Modules and Features
| File | Responsibility |
| :--- | :--- |
| `main.py` | CLI runner and unified analysis pipeline |
| `app.py` | Streamlit + Plotly interactive dashboard (v2.0) |
| `analyzer/parser.py` | Log file validation, reading, and regex parsing |
| `analyzer/brute_force.py` | Brute-force SSH login detection |
| `analyzer/suspicious_ip.py` | Cross-log suspicious IP identification |
| `analyzer/web_detection.py` | Web attack pattern detection |
| `analyzer/port_scan.py` | Firewall port-scan detection |
| `analyzer/risk_score.py` | Risk scoring and TXT/CSV report generation |
| `analyzer/pdf_report.py` | Formatted PDF security report export (`v2.0`) |
| `analyzer/ml_anomaly.py` | Isolation Forest ML behavioral anomaly detection (`v2.0`) |
| `analyzer/threat_intel.py` | IP scope classification & optional AbuseIPDB lookup (`v2.0`) |
| `analyzer/alerts_notifier.py` | SMTP email alerts with dry-run preview (`v2.0`) |
| `analyzer/history.py` | SQLite storage for historical runs & alerts (`v2.0`) |
| `analyzer/live_collector.py` | Real-time host & network surroundings telemetry via `psutil` (`v3.0`) |
| `analyzer/predictor.py` | Predictive threat outcome engine, Security Posture Grade & MITRE ATT&CK (`v3.0`/`v4.0`) |
| `analyzer/soar_playbook.py` | Automated SOAR Linux/Windows firewall remediation playbooks (`v4.0`) |
| `analyzer/custom_rules.py` | Sigma-inspired custom regex detection rule engine (`v4.0`) |

## Industry References & Inspiration
- **Fail2Ban / CrowdSec** — Sliding-window retry thresholds (`maxretry` / `findtime`) and actionable firewall mitigation commands.
- **Wazuh / Elastic SIEM / Splunk SOAR** — Multi-source log normalization, MITRE ATT&CK technique tagging (`T1110`, `T1190`, `T1046`), interactive attack topology, and automated SOAR response playbooks.
- **Sigma** — Portable, rule-driven detection signatures (`LG-001`, `LG-002`, `LG-003` + custom UI rules).

## Installation Instructions
```bash
cd LogGuard
python -m venv venv
# Windows:
venv\Scripts\activate
# Linux/macOS:
# source venv/bin/activate

pip install -r requirements.txt
```

## How to Run the Project

### 1. Run CLI Analysis & Generate Reports
```bash
python main.py
```
This analyzes the sample logs in `data/` and writes `reports/security_report.txt` and `reports/security_report.csv`.

### 2. Launch the Interactive Dashboard
```bash
streamlit run app.py
```

### 3. Run Automated Tests
```bash
pytest
```

## Sample Results
Running `python main.py` against the included sample logs (`data/auth.log`, `data/access.log`, `data/firewall.log`) detects:
- **Brute Force Alerts:** `192.168.1.10` (15 failed attempts) and `192.168.1.30` (10 failed attempts)
- **Web Attack Patterns:** `192.168.1.10` (SQLi-like query, traversal, sensitive path probing) and `192.168.1.50` (repeated denied logins + 404 probing)
- **Port Scan Activity:** `192.168.1.30` (24 unique destination ports in firewall logs)
- **Normal Traffic:** `192.168.1.20` (normal web browsing + successful SSH login) remains `LOW` risk.

## Limitations and Future Improvements
- Pattern-based detection flags *possible* suspicious activity; it does not prove an attack succeeded or that an IP is malicious.
- Future enhancements: real-time log tailing, email/webhook notifications, threat intelligence IP reputation lookups, PDF export, and ML-based anomaly detection.

## Security and Authorization Disclaimer
> **This project is developed strictly for educational and authorized cybersecurity monitoring purposes. Analyze only log files from systems you own or have explicit permission to monitor.**
