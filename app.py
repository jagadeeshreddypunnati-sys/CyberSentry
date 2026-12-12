"""LogGuard v3.0: Professional SOC / SIEM Dashboard with Live Surroundings Telemetry,
Predictive Threat Outcomes, MITRE ATT&CK Mapping, and Dark/Light Mode.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from analyzer.alerts_notifier import send_email_alert
from analyzer.history import get_alert_history, get_analysis_history
from analyzer.live_collector import collect_live_network_telemetry
from analyzer.pdf_report import generate_pdf_bytes
from analyzer.risk_score import format_txt_report
from analyzer.threat_intel import enrich_suspicious_ips
from main import run_analysis_from_contents

st.set_page_config(
    page_title="LogGuard SOC | Threat Detection & Prediction",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def _apply_theme(dark_mode: bool) -> Dict[str, str]:
    """Inject professional Dark SOC or Light Enterprise CSS and return chart palette."""
    if dark_mode:
        palette = {
            "bg": "#070B14",
            "card": "#0F172A",
            "border": "#1E293B",
            "text": "#F1F5F9",
            "muted": "#94A3B8",
            "accent": "#00D4FF",
            "plotly_template": "plotly_dark",
            "chart_bg": "#0F172A",
        }
    else:
        palette = {
            "bg": "#F8FAFC",
            "card": "#FFFFFF",
            "border": "#E2E8F0",
            "text": "#0F172A",
            "muted": "#64748B",
            "accent": "#0284C7",
            "plotly_template": "plotly_white",
            "chart_bg": "#FFFFFF",
        }

    st.markdown(
        f"""
        <style>
        .stApp {{
            background-color: {palette['bg']};
            color: {palette['text']};
        }}
        .soc-header {{
            background: linear-gradient(135deg, {palette['card']} 0%, {palette['bg']} 100%);
            border: 1px solid {palette['border']};
            border-left: 4px solid {palette['accent']};
            border-radius: 12px;
            padding: 18px 24px;
            margin-bottom: 18px;
        }}
        .soc-title {{
            font-size: 1.75rem;
            font-weight: 800;
            letter-spacing: -0.02em;
            color: {palette['text']};
            margin: 0;
        }}
        .soc-subtitle {{
            font-size: 0.9rem;
            color: {palette['muted']};
            margin-top: 4px;
        }}
        .kpi-card {{
            background: {palette['card']};
            border: 1px solid {palette['border']};
            border-radius: 12px;
            padding: 16px 20px;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.08);
        }}
        .kpi-label {{
            font-size: 0.78rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: {palette['muted']};
            margin-bottom: 6px;
        }}
        .kpi-value {{
            font-size: 1.85rem;
            font-weight: 800;
            color: {palette['text']};
        }}
        .risk-badge-HIGH {{
            background-color: rgba(239, 68, 68, 0.16);
            color: #EF4444;
            border: 1px solid #EF4444;
            padding: 4px 12px;
            border-radius: 999px;
            font-weight: 700;
            font-size: 0.85rem;
        }}
        .risk-badge-MEDIUM {{
            background-color: rgba(245, 158, 11, 0.16);
            color: #F59E0B;
            border: 1px solid #F59E0B;
            padding: 4px 12px;
            border-radius: 999px;
            font-weight: 700;
            font-size: 0.85rem;
        }}
        .risk-badge-LOW {{
            background-color: rgba(16, 185, 129, 0.16);
            color: #10B981;
            border: 1px solid #10B981;
            padding: 4px 12px;
            border-radius: 999px;
            font-weight: 700;
            font-size: 0.85rem;
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )
    return palette


def _load_sample_file(path: str) -> str | None:
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    return None


def _build_timeline_df(
    auth_records: List[Dict[str, Any]],
    access_records: List[Dict[str, Any]],
    firewall_records: List[Dict[str, Any]],
) -> pd.DataFrame:
    rows: List[Dict[str, Any]] = []
    for rec in auth_records + access_records + firewall_records:
        ts = rec.get("timestamp")
        if ts is not None:
            rows.append({"timestamp": ts, "log_type": rec.get("log_type", "unknown")})
    if not rows:
        return pd.DataFrame()
    df = pd.DataFrame(rows)
    df["minute"] = pd.to_datetime(df["timestamp"]).dt.floor("min")
    return df.groupby(["minute", "log_type"]).size().reset_index(name="events")


def main() -> None:
    with st.sidebar:
        st.title("🛡️ LogGuard SOC")
        dark_mode = st.toggle("🌙 Dark SOC Mode", value=True)
        st.divider()

        st.header("Telemetry & Log Source")
        source_mode = st.radio(
            "Select Input Mode",
            [
                "Live Host & Network Surroundings",
                "Built-in Sample Logs",
                "Upload Custom Log Files",
            ],
            index=1,
        )

        auth_text = None
        access_text = None
        firewall_text = None
        live_telemetry: Dict[str, Any] | None = None
        extra_fw_records: List[Dict[str, Any]] = []

        if source_mode == "Live Host & Network Surroundings":
            if st.button("🔄 Scan Live Surroundings Now", use_container_width=True):
                st.rerun()
            live_telemetry = collect_live_network_telemetry()
            extra_fw_records = live_telemetry.get("firewall_records", [])
            st.success(
                f"Captured {live_telemetry['total_connections']} live connections on `{live_telemetry['hostname']}`"
            )
        elif source_mode == "Built-in Sample Logs":
            auth_text = _load_sample_file(os.path.join("data", "auth.log"))
            access_text = _load_sample_file(os.path.join("data", "access.log"))
            firewall_text = _load_sample_file(os.path.join("data", "firewall.log"))
            # Also capture a lightweight live snapshot for the Surroundings tab
            live_telemetry = collect_live_network_telemetry(max_connections=100)
        else:
            auth_file = st.file_uploader("Upload SSH `auth.log`", type=["log", "txt"])
            access_file = st.file_uploader("Upload Web `access.log`", type=["log", "txt"])
            firewall_file = st.file_uploader("Upload `firewall.log`", type=["log", "txt"])

            if auth_file is not None:
                auth_text = auth_file.getvalue().decode("utf-8", errors="replace")
            if access_file is not None:
                access_text = access_file.getvalue().decode("utf-8", errors="replace")
            if firewall_file is not None:
                firewall_text = firewall_file.getvalue().decode("utf-8", errors="replace")
            live_telemetry = collect_live_network_telemetry(max_connections=100)

        st.divider()
        st.header("Detection Thresholds")
        bf_threshold = st.slider("Brute-force failed attempts", min_value=3, max_value=25, value=5)
        bf_window = st.slider("Brute-force window (minutes)", min_value=1, max_value=30, value=5)
        ps_threshold = st.slider("Port-scan unique ports", min_value=5, max_value=50, value=20)
        save_history = st.checkbox("Save run to SQLite history", value=False)

        st.divider()
        st.header("Threat Intel (Optional)")
        abuseipdb_key = st.text_input("AbuseIPDB API Key", type="password", placeholder="Optional")

    palette = _apply_theme(dark_mode)

    if not any([auth_text, access_text, firewall_text, extra_fw_records]):
        st.info("No log entries or active remote connections found yet. Upload a log file or switch to Sample/Live mode.")
        return

    result = run_analysis_from_contents(
        auth_content=auth_text,
        access_content=access_text,
        firewall_content=firewall_text,
        extra_firewall_records=extra_fw_records,
        brute_force_threshold=bf_threshold,
        brute_force_window_minutes=bf_window,
        port_scan_threshold=ps_threshold,
        save_to_disk=True,
        output_dir="reports",
        record_history=save_history,
    )

    report = result["report_data"]
    alerts = report.get("alerts", [])
    ip_risks = report.get("ip_risks", [])
    ml_anomalies = report.get("ml_anomalies", [])
    prediction = report.get("threat_prediction", {})
    high_risk_alerts = sum(1 for a in alerts if a.get("severity") == "HIGH")
    overall = report["overall_risk"]

    # Hero Command Header
    st.markdown(
        f"""
        <div class="soc-header">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
                <div>
                    <p class="soc-title">🛡️ LogGuard Security Operations Center</p>
                    <p class="soc-subtitle">
                        Mode: <b>{source_mode}</b> &nbsp;|&nbsp;
                        Analyzed: <code>{report['generated_at']}</code> &nbsp;|&nbsp;
                        Forecast: <b>{prediction.get('overall_forecast', 'NORMAL')}</b>
                    </p>
                </div>
                <div>
                    <span class="risk-badge-{overall}">OVERALL RISK: {overall}</span>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # KPI Row
    col1, col2, col3, col4, col5 = st.columns(5)
    kpis = [
        (col1, "Events Analyzed", f"{report['total_entries']:,}"),
        (col2, "Unique IPs", f"{report['unique_ips']:,}"),
        (col3, "Failed Logins", f"{report['failed_login_attempts']:,}"),
        (col4, "Active Alerts", f"{len(alerts):,}"),
        (col5, "Escalation Prob.", f"{prediction.get('max_escalation_probability', 0)}%"),
    ]
    for col, label, value in kpis:
        with col:
            st.markdown(
                f"<div class='kpi-card'><div class='kpi-label'>{label}</div>"
                f"<div class='kpi-value'>{value}</div></div>",
                unsafe_allow_html=True,
            )

    st.write("")
    tab_overview, tab_live, tab_ml_intel, tab_history_alerts = st.tabs(
        [
            "🎯 Threat Overview & Predictions",
            "📡 Live Surroundings Telemetry",
            "🤖 ML Anomalies & Threat Intel",
            "🗄️ History & Email Alerts",
        ]
    )

    with tab_overview:
        c1, c2, c3 = st.columns([1, 1, 1.2])

        with c1:
            st.subheader("Escalation Risk Gauge")
            max_prob = prediction.get("max_escalation_probability", 0)
            fig_gauge = go.Figure(
                go.Indicator(
                    mode="gauge+number",
                    value=max_prob,
                    number={"suffix": "%"},
                    gauge={
                        "axis": {"range": [0, 100]},
                        "bar": {"color": palette["accent"]},
                        "steps": [
                            {"range": [0, 35], "color": "rgba(16, 185, 129, 0.25)"},
                            {"range": [35, 70], "color": "rgba(245, 158, 11, 0.25)"},
                            {"range": [70, 100], "color": "rgba(239, 68, 68, 0.30)"},
                        ],
                    },
                )
            )
            fig_gauge.update_layout(
                template=palette["plotly_template"],
                paper_bgcolor=palette["chart_bg"],
                height=280,
                margin=dict(t=25, b=10, l=20, r=20),
            )
            st.plotly_chart(fig_gauge, use_container_width=True)

        with c2:
            st.subheader("IP Risk Distribution")
            if ip_risks:
                risk_df = pd.DataFrame(ip_risks)
                dist = (
                    risk_df["risk_level"]
                    .value_counts()
                    .reindex(["HIGH", "MEDIUM", "LOW"], fill_value=0)
                    .reset_index()
                )
                dist.columns = ["Risk Level", "Count"]
                fig_dist = px.pie(
                    dist,
                    names="Risk Level",
                    values="Count",
                    hole=0.58,
                    color="Risk Level",
                    color_discrete_map={"HIGH": "#EF4444", "MEDIUM": "#F59E0B", "LOW": "#10B981"},
                    template=palette["plotly_template"],
                )
                fig_dist.update_layout(
                    paper_bgcolor=palette["chart_bg"],
                    plot_bgcolor=palette["chart_bg"],
                    height=280,
                    margin=dict(t=20, b=20, l=20, r=20),
                )
                st.plotly_chart(fig_dist, use_container_width=True)

        with c3:
            st.subheader("Top Suspicious IPs")
            if ip_risks:
                top_df = pd.DataFrame(ip_risks)
                top_df = top_df[top_df["risk_score"] > 0].head(8)
                if not top_df.empty:
                    fig_ips = px.bar(
                        top_df.sort_values("risk_score", ascending=True),
                        x="risk_score",
                        y="ip",
                        orientation="h",
                        color="risk_level",
                        color_discrete_map={"HIGH": "#EF4444", "MEDIUM": "#F59E0B", "LOW": "#10B981"},
                        labels={"risk_score": "Risk Score", "ip": "IP", "risk_level": "Level"},
                        template=palette["plotly_template"],
                    )
                    fig_ips.update_layout(
                        paper_bgcolor=palette["chart_bg"],
                        plot_bgcolor=palette["chart_bg"],
                        height=280,
                        margin=dict(t=20, b=20, l=20, r=20),
                    )
                    st.plotly_chart(fig_ips, use_container_width=True)
                else:
                    st.success("No suspicious IPs detected above threshold.")

        timeline_df = _build_timeline_df(
            result.get("auth_records", []),
            result.get("access_records", []),
            result.get("firewall_records", []),
        )
        if not timeline_df.empty:
            st.subheader("Multi-Source Activity Timeline")
            fig_time = px.area(
                timeline_df,
                x="minute",
                y="events",
                color="log_type",
                labels={"minute": "Time", "events": "Events", "log_type": "Source"},
                template=palette["plotly_template"],
            )
            fig_time.update_layout(
                paper_bgcolor=palette["chart_bg"],
                plot_bgcolor=palette["chart_bg"],
                height=260,
                margin=dict(t=20, b=20, l=20, r=20),
            )
            st.plotly_chart(fig_time, use_container_width=True)

        st.subheader("Predictive Threat Outcomes & Recommended Mitigations")
        ip_preds = prediction.get("ip_predictions", [])
        if ip_preds:
            st.dataframe(pd.DataFrame(ip_preds), use_container_width=True, hide_index=True)
        else:
            st.success("No threat escalation predicted.")

        st.subheader("MITRE ATT&CK Enriched Security Alerts")
        if alerts:
            cols = [c for c in ["mitre_id", "mitre_tactic", "ip", "detection", "severity", "reason", "timestamp"] if c in alerts[0]]
            st.dataframe(pd.DataFrame(alerts)[cols], use_container_width=True, hide_index=True)
        else:
            st.success("No security alerts triggered.")

        st.subheader("Export Security Reports")
        dl_col1, dl_col2, dl_col3 = st.columns(3)
        txt_report = format_txt_report(report)
        csv_report = pd.DataFrame(ip_risks).to_csv(index=False) if ip_risks else ""
        pdf_bytes = generate_pdf_bytes(report)

        with dl_col1:
            st.download_button("📄 Download TXT", data=txt_report, file_name="security_report.txt", mime="text/plain", use_container_width=True)
        with dl_col2:
            st.download_button("📊 Download CSV", data=csv_report, file_name="security_report.csv", mime="text/csv", use_container_width=True)
        with dl_col3:
            st.download_button("📕 Download PDF", data=pdf_bytes, file_name="security_report.pdf", mime="application/pdf", use_container_width=True)

    with tab_live:
        st.subheader("Live Host & Network Surroundings Telemetry")
        if live_telemetry:
            h1, h2, h3, h4 = st.columns(4)
            h1.metric("Host", live_telemetry["hostname"])
            h2.metric("OS", live_telemetry["os"])
            h3.metric("CPU Usage", f"{live_telemetry['cpu_percent']}%")
            h4.metric("Memory Usage", f"{live_telemetry['memory_percent']}%")

            st.write(f"**Listening Ports:** `{live_telemetry['listening_ports']}`")
            if live_telemetry["connections"]:
                st.dataframe(pd.DataFrame(live_telemetry["connections"]), use_container_width=True, hide_index=True)
            else:
                st.info("No active network connections captured.")

    with tab_ml_intel:
        st.subheader("Machine Learning Behavioral Anomaly Detection (Isolation Forest)")
        if ml_anomalies:
            st.dataframe(pd.DataFrame(ml_anomalies), use_container_width=True, hide_index=True)
        else:
            st.info("No behavioral outliers flagged (requires at least 4 distinct IP profiles with activity).")

        st.subheader("IP Reputation & Network Scope Enrichment")
        suspicious_ip_list = [r["ip"] for r in ip_risks if r.get("risk_score", 0) > 0]
        if suspicious_ip_list:
            intel_rows = enrich_suspicious_ips(suspicious_ip_list, api_key=abuseipdb_key or None)
            st.dataframe(pd.DataFrame(intel_rows), use_container_width=True, hide_index=True)
        else:
            st.success("No suspicious IPs to enrich.")

    with tab_history_alerts:
        st.subheader("Historical Analysis Runs (SQLite)")
        db_path = os.path.join("reports", "history.db")
        history_rows = get_analysis_history(db_path)
        if history_rows:
            hist_df = pd.DataFrame(history_rows)
            st.dataframe(hist_df, use_container_width=True, hide_index=True)
            if len(hist_df) > 1:
                fig_hist = px.line(
                    hist_df.sort_values("id"),
                    x="generated_at",
                    y=["failed_login_attempts", "suspicious_web_requests", "port_scan_events"],
                    labels={"generated_at": "Run Timestamp", "value": "Count", "variable": "Metric"},
                    template=palette["plotly_template"],
                )
                fig_hist.update_layout(paper_bgcolor=palette["chart_bg"], plot_bgcolor=palette["chart_bg"])
                st.plotly_chart(fig_hist, use_container_width=True)
        else:
            st.caption("No saved history runs yet. Enable 'Save run to SQLite history' in the sidebar.")

        st.subheader("Historical Alerts Log")
        alert_hist = get_alert_history(db_path)
        if alert_hist:
            st.dataframe(pd.DataFrame(alert_hist), use_container_width=True, hide_index=True)

        st.divider()
        st.subheader("Email Security Alert Notification")
        with st.form("email_alert_form"):
            e_col1, e_col2 = st.columns(2)
            with e_col1:
                smtp_host = st.text_input("SMTP Host", value="smtp.gmail.com")
                smtp_port = st.number_input("SMTP Port", value=587, min_value=1, max_value=65535)
                sender = st.text_input("Sender Email", value="logguard@example.com")
            with e_col2:
                recipient = st.text_input("Recipient Email", value="soc@example.com")
                smtp_user = st.text_input("SMTP Username", value="")
                smtp_pass = st.text_input("SMTP Password", type="password", value="")
            dry_run = st.checkbox("Dry-Run Preview Only (do not send actual email)", value=True)
            submitted = st.form_submit_button("Send / Preview High-Risk Alert")
            if submitted:
                email_res = send_email_alert(
                    report,
                    smtp_host=smtp_host,
                    smtp_port=int(smtp_port),
                    sender=sender,
                    recipient=recipient,
                    username=smtp_user,
                    password=smtp_pass,
                    dry_run=dry_run,
                )
                if email_res.get("dry_run"):
                    st.info(email_res["message"])
                    st.code(email_res["preview"], language="text")
                elif email_res.get("sent"):
                    st.success(email_res["message"])
                else:
                    st.error(email_res["message"])

    st.divider()
    st.caption(
        "Disclaimer: LogGuard is designed strictly for educational and authorized cybersecurity monitoring. "
        "Detections and predictions indicate suspicious patterns and do not prove that an attack succeeded."
    )


if __name__ == "__main__":
    main()
