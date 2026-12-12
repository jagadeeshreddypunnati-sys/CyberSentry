"""LogGuard v4.0: Next-Gen SOC / SIEM & SOAR Platform with Live Surroundings Telemetry,
Interactive Attack Graph, Incident Forensics, Sigma-Style Rules, and Dark/Light Mode.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from analyzer.alerts_notifier import send_email_alert
from analyzer.custom_rules import DEFAULT_SIGMA_RULES, evaluate_custom_rules
from analyzer.history import (
    get_alert_history,
    get_analysis_history,
    get_ip_policies,
    save_analysis_history,
    set_ip_policy,
)
from analyzer.live_collector import collect_live_network_telemetry
from analyzer.pdf_report import generate_pdf_bytes
from analyzer.risk_score import format_txt_report
from analyzer.soar_playbook import build_soar_playbook_scripts, generate_mitigation_commands
from analyzer.threat_intel import enrich_suspicious_ips
from main import run_analysis_from_contents

st.set_page_config(
    page_title="LogGuard SOC v4.0 | SIEM & SOAR",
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
        .grade-pill {{
            background-color: rgba(0, 212, 255, 0.14);
            color: {palette['accent']};
            border: 1px solid {palette['accent']};
            padding: 4px 12px;
            border-radius: 999px;
            font-weight: 800;
            font-size: 0.85rem;
            margin-right: 8px;
        }}
        div[data-testid="stHorizontalBlock"] div.stButton > button {{
            background: {palette['card']};
            color: {palette['text']};
            border: 1px solid {palette['border']};
            border-radius: 12px;
            padding: 16px 18px;
            text-align: left;
            width: 100%;
            min-height: 96px;
            white-space: pre-line;
            line-height: 1.35;
            font-weight: 700;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.08);
            transition: border-color 0.2s ease, transform 0.15s ease;
        }}
        div[data-testid="stHorizontalBlock"] div.stButton > button:hover {{
            border-color: {palette['accent']};
            transform: translateY(-2px);
        }}
        .drilldown-box {{
            background: {palette['card']};
            border: 1px solid {palette['accent']};
            border-radius: 12px;
            padding: 16px 20px;
            margin-top: 10px;
            margin-bottom: 16px;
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


def _build_attack_graph(alerts: List[Dict[str, Any]], palette: Dict[str, str]) -> go.Figure:
    """Build an interactive Plotly Attack Path Topology (Source IP -> MITRE Technique -> Target)."""
    fig = go.Figure()
    if not alerts:
        return fig

    ips = sorted({a.get("ip", "") for a in alerts})
    techs = sorted({f"{a.get('mitre_id', 'T1595')} {a.get('detection', '')}" for a in alerts})
    target = "Protected Infrastructure"

    pos: Dict[str, tuple[float, float]] = {}
    for i, ip in enumerate(ips):
        pos[ip] = (0.0, float(len(ips) - 1 - i) if len(ips) > 1 else 0.5)
    for i, tech in enumerate(techs):
        pos[tech] = (1.0, float(len(techs) - 1 - i) if len(techs) > 1 else 0.5)
    pos[target] = (2.0, max(len(ips), len(techs), 2) / 2.0 - 0.5)

    edge_x: List[float | None] = []
    edge_y: List[float | None] = []
    for a in alerts:
        ip = a.get("ip", "")
        tech = f"{a.get('mitre_id', 'T1595')} {a.get('detection', '')}"
        if ip in pos and tech in pos:
            edge_x.extend([pos[ip][0], pos[tech][0], None])
            edge_y.extend([pos[ip][1], pos[tech][1], None])
            edge_x.extend([pos[tech][0], pos[target][0], None])
            edge_y.extend([pos[tech][1], pos[target][1], None])

    fig.add_trace(
        go.Scatter(
            x=edge_x,
            y=edge_y,
            mode="lines",
            line=dict(width=1.8, color="rgba(148, 163, 184, 0.55)"),
            hoverinfo="none",
        )
    )

    node_x, node_y, node_text, node_colors, node_sizes = [], [], [], [], []
    for ip in ips:
        node_x.append(pos[ip][0])
        node_y.append(pos[ip][1])
        node_text.append(f"Attacker/Source: {ip}")
        node_colors.append("#EF4444")
        node_sizes.append(20)
    for tech in techs:
        node_x.append(pos[tech][0])
        node_y.append(pos[tech][1])
        node_text.append(f"MITRE Vector: {tech}")
        node_colors.append("#F59E0B")
        node_sizes.append(22)
    node_x.append(pos[target][0])
    node_y.append(pos[target][1])
    node_text.append(target)
    node_colors.append(palette["accent"])
    node_sizes.append(28)

    fig.add_trace(
        go.Scatter(
            x=node_x,
            y=node_y,
            mode="markers+text",
            text=[t.split(": ")[-1] for t in node_text],
            textposition="top center",
            hovertext=node_text,
            hoverinfo="text",
            marker=dict(size=node_sizes, color=node_colors, line=dict(width=2, color="#FFFFFF")),
        )
    )
    fig.update_layout(
        template=palette["plotly_template"],
        paper_bgcolor=palette["chart_bg"],
        plot_bgcolor=palette["chart_bg"],
        showlegend=False,
        height=320,
        margin=dict(t=20, b=20, l=20, r=20),
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[-0.3, 2.3]),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
    )
    return fig


def main() -> None:
    if "sigma_rules" not in st.session_state:
        st.session_state["sigma_rules"] = [dict(r) for r in DEFAULT_SIGMA_RULES]
    if "selected_kpi" not in st.session_state:
        st.session_state["selected_kpi"] = None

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
        live_telemetry=live_telemetry if source_mode == "Live Host & Network Surroundings" else None,
        brute_force_threshold=bf_threshold,
        brute_force_window_minutes=bf_window,
        port_scan_threshold=ps_threshold,
        save_to_disk=True,
        output_dir="reports",
        record_history=save_history,
    )

    report = result["report_data"]
    all_records = result.get("auth_records", []) + result.get("access_records", []) + result.get("firewall_records", [])
    alerts = report.get("alerts", [])
    ip_risks = report.get("ip_risks", [])
    ml_anomalies = report.get("ml_anomalies", [])
    prediction = report.get("threat_prediction", {})
    posture = report.get("security_posture", {"posture_grade": "A", "posture_score": 100})
    overall = report["overall_risk"]
    db_path = os.path.join("reports", "history.db")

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
                    <span class="grade-pill">POSTURE: {posture['posture_grade']} ({posture['posture_score']}/100)</span>
                    <span class="risk-badge-{overall}">OVERALL RISK: {overall}</span>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Interactive Clickable KPI Row
    col1, col2, col3, col4, col5 = st.columns(5)
    kpis = [
        (col1, "events", "EVENTS ANALYZED", f"{report['total_entries']:,}"),
        (col2, "ips", "UNIQUE IPS", f"{report['unique_ips']:,}"),
        (col3, "failed", "FAILED LOGINS", f"{report['failed_login_attempts']:,}"),
        (col4, "alerts", "ACTIVE ALERTS", f"{len(alerts):,}"),
        (col5, "escalation", "ESCALATION PROB.", f"{prediction.get('max_escalation_probability', 0)}%"),
    ]
    for col, key_id, label, value in kpis:
        with col:
            if st.button(f"{label}\n{value}", key=f"kpi_btn_{key_id}", use_container_width=True):
                if st.session_state["selected_kpi"] == key_id:
                    st.session_state["selected_kpi"] = None
                else:
                    st.session_state["selected_kpi"] = key_id

    selected_kpi = st.session_state.get("selected_kpi")
    if selected_kpi:
        d_head, d_close = st.columns([6, 1])
        with d_close:
            if st.button("✖ Close", key="close_kpi_drilldown", use_container_width=True):
                st.session_state["selected_kpi"] = None
                st.rerun()

        if selected_kpi == "events":
            with d_head:
                st.subheader(f"📋 Events Analyzed ({len(all_records)} records)")
            if all_records:
                ev_rows = [
                    {
                        "log_type": r.get("log_type", ""),
                        "timestamp": str(r.get("timestamp", "")),
                        "ip": r.get("ip", ""),
                        "details": r.get("raw", ""),
                    }
                    for r in all_records
                ]
                st.dataframe(pd.DataFrame(ev_rows), use_container_width=True, hide_index=True)
            else:
                st.info("No parsed event records available.")

        elif selected_kpi == "ips":
            with d_head:
                st.subheader(f"🌐 Unique IPs & Risk Breakdown ({len(ip_risks)} IPs)")
            if ip_risks:
                st.dataframe(pd.DataFrame(ip_risks), use_container_width=True, hide_index=True)
            else:
                st.info("No unique IP records available.")

        elif selected_kpi == "failed":
            failed_rows = [
                {
                    "timestamp": str(r.get("timestamp", "")),
                    "ip": r.get("ip", ""),
                    "username": r.get("username", ""),
                    "port": r.get("port", ""),
                    "event": r.get("event", ""),
                }
                for r in result.get("auth_records", [])
                if r.get("event") in ("Failed password", "Invalid user")
            ]
            with d_head:
                st.subheader(f"🔐 Failed Login Attempts ({len(failed_rows)} events)")
            if failed_rows:
                st.dataframe(pd.DataFrame(failed_rows), use_container_width=True, hide_index=True)
            else:
                st.success("0 failed SSH login attempts recorded in this dataset.")

        elif selected_kpi == "alerts":
            with d_head:
                st.subheader(f"🚨 Active Security Alerts ({len(alerts)} alerts)")
            if alerts:
                cols = [c for c in ["mitre_id", "mitre_tactic", "ip", "detection", "severity", "reason", "timestamp"] if c in alerts[0]]
                st.dataframe(pd.DataFrame(alerts)[cols], use_container_width=True, hide_index=True)
            else:
                st.success("No active security alerts.")

        elif selected_kpi == "escalation":
            ip_preds = prediction.get("ip_predictions", [])
            with d_head:
                st.subheader(
                    f"📈 Escalation Forecast — Max Probability: {prediction.get('max_escalation_probability', 0)}%"
                )
            st.caption(prediction.get("overall_forecast", ""))
            if ip_preds:
                st.dataframe(pd.DataFrame(ip_preds), use_container_width=True, hide_index=True)
            else:
                st.success("No escalation risk predicted.")

    st.write("")
    tab_overview, tab_forensics, tab_sigma, tab_live, tab_ml_intel, tab_history_alerts = st.tabs(
        [
            "🎯 Threat Overview",
            "🔍 Incident Investigation & SOAR",
            "📜 Sigma Custom Rules",
            "📡 Live Surroundings",
            "🤖 ML & Threat Intel",
            "🗄️ History & Email",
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

        if alerts:
            st.subheader("Interactive Attack Path Topology (Source IP → MITRE Vector → Target)")
            st.plotly_chart(_build_attack_graph(alerts, palette), use_container_width=True)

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

    with tab_forensics:
        st.subheader("Incident Investigation & SOAR Response")
        ip_preds = prediction.get("ip_predictions", [])
        if ip_preds:
            st.write("**Predictive Threat Outcomes**")
            st.dataframe(pd.DataFrame(ip_preds), use_container_width=True, hide_index=True)

        available_ips = [r["ip"] for r in ip_risks] if ip_risks else []
        if available_ips:
            selected_ip = st.selectbox("Select IP for Forensic Deep-Dive & SOAR Action", available_ips)
            pol_c1, pol_c2 = st.columns(2)
            with pol_c1:
                if st.button(f"🚫 Quarantine / Block {selected_ip}", use_container_width=True):
                    set_ip_policy(selected_ip, "BLOCKED", "Blocked via LogGuard SOAR", db_path=db_path)
                    st.warning(f"`{selected_ip}` marked as BLOCKED in policy database.")
            with pol_c2:
                if st.button(f"✅ Whitelist {selected_ip}", use_container_width=True):
                    set_ip_policy(selected_ip, "WHITELISTED", "Whitelisted via LogGuard SOAR", db_path=db_path)
                    st.success(f"`{selected_ip}` marked as WHITELISTED in policy database.")

            cmds = generate_mitigation_commands(selected_ip)
            with st.expander(f"Ready-to-Execute Firewall Commands for {selected_ip}", expanded=True):
                st.code(
                    f"# Linux (UFW)\n{cmds['linux_ufw']}\n\n"
                    f"# Windows PowerShell (Admin)\n{cmds['windows_powershell']}\n\n"
                    f"# Nginx WAF\n{cmds['nginx_waf']}",
                    language="bash",
                )

            ip_raw_logs = [
                {
                    "log_type": r.get("log_type", ""),
                    "timestamp": str(r.get("timestamp", "")),
                    "raw": r.get("raw", ""),
                }
                for r in all_records
                if r.get("ip") == selected_ip
            ]
            st.write(f"**Forensic Raw Log Trail for `{selected_ip}` ({len(ip_raw_logs)} events)**")
            if ip_raw_logs:
                st.dataframe(pd.DataFrame(ip_raw_logs), use_container_width=True, hide_index=True)

        playbooks = build_soar_playbook_scripts(ip_preds)
        st.subheader("Download SOAR Automated Remediation Playbooks")
        pb_c1, pb_c2 = st.columns(2)
        with pb_c1:
            st.download_button(
                "🐧 Download Linux UFW Playbook (.sh)",
                data=playbooks["bash_script"],
                file_name="mitigation_playbook.sh",
                mime="text/x-shellscript",
                use_container_width=True,
            )
        with pb_c2:
            st.download_button(
                "🪟 Download Windows Firewall Playbook (.ps1)",
                data=playbooks["powershell_script"],
                file_name="mitigation_playbook.ps1",
                mime="text/plain",
                use_container_width=True,
            )

        policies = get_ip_policies(db_path=db_path)
        if policies:
            st.subheader("Active IP Quarantine / Whitelist Policy")
            st.dataframe(pd.DataFrame(policies), use_container_width=True, hide_index=True)

    with tab_sigma:
        st.subheader("Sigma-Style Custom Detection Rules")
        with st.form("add_sigma_rule"):
            sc1, sc2, sc3 = st.columns(3)
            with sc1:
                rule_title = st.text_input("Rule Title", placeholder="e.g. Admin Panel Brute Probe")
                rule_log_type = st.selectbox("Target Log Type", ["any", "auth", "access", "firewall"])
            with sc2:
                rule_field = st.text_input("Field to Match", value="raw")
                rule_pattern = st.text_input("Regex Pattern", placeholder="e.g. /wp-admin|phpmyadmin")
            with sc3:
                rule_severity = st.selectbox("Severity", ["HIGH", "MEDIUM", "LOW"])
                rule_mitre = st.text_input("MITRE ID", value="T1190")
            if st.form_submit_button("➕ Add Custom Rule"):
                if rule_title and rule_pattern:
                    st.session_state["sigma_rules"].append(
                        {
                            "id": f"CUSTOM-{len(st.session_state['sigma_rules']) + 1:03d}",
                            "title": rule_title,
                            "log_type": rule_log_type,
                            "field": rule_field,
                            "pattern": rule_pattern,
                            "severity": rule_severity,
                            "mitre_id": rule_mitre,
                            "enabled": True,
                        }
                    )
                    st.success(f"Added rule `{rule_title}`")

        st.write("**Active Rules**")
        st.dataframe(pd.DataFrame(st.session_state["sigma_rules"]), use_container_width=True, hide_index=True)

        sigma_matches = evaluate_custom_rules(all_records, st.session_state["sigma_rules"])
        st.write(f"**Rule Matches ({len(sigma_matches)})**")
        if sigma_matches:
            st.dataframe(pd.DataFrame(sigma_matches), use_container_width=True, hide_index=True)
        else:
            st.info("No custom Sigma rule matches in current logs.")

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
        "Detections, predictions, and SOAR playbooks indicate suspicious patterns and require authorized review."
    )


if __name__ == "__main__":
    main()
