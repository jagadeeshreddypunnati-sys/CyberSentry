"""Module 6: LogGuard Interactive Cybersecurity Dashboard (Streamlit + Plotly)."""

from __future__ import annotations

import os

import pandas as pd
import plotly.express as px
import streamlit as st

from analyzer.history import get_analysis_history
from analyzer.risk_score import format_txt_report
from main import run_analysis_from_contents

st.set_page_config(
    page_title="LogGuard | Security Log Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    .stApp {
        background-color: #0B1120;
        color: #F3F4F6;
    }
    .kpi-card {
        background: #111827;
        border: 1px solid #1F2937;
        border-radius: 10px;
        padding: 16px 20px;
        text-align: left;
    }
    .kpi-label {
        font-size: 0.85rem;
        color: #9CA3AF;
        margin-bottom: 4px;
    }
    .kpi-value {
        font-size: 1.8rem;
        font-weight: 700;
        color: #F9FAFB;
    }
    .risk-badge-HIGH {
        background-color: rgba(239, 68, 68, 0.2);
        color: #F87171;
        border: 1px solid #EF4444;
        padding: 4px 12px;
        border-radius: 999px;
        font-weight: 700;
    }
    .risk-badge-MEDIUM {
        background-color: rgba(245, 158, 11, 0.2);
        color: #FBBF24;
        border: 1px solid #F59E0B;
        padding: 4px 12px;
        border-radius: 999px;
        font-weight: 700;
    }
    .risk-badge-LOW {
        background-color: rgba(16, 185, 129, 0.2);
        color: #34D399;
        border: 1px solid #10B981;
        padding: 4px 12px;
        border-radius: 999px;
        font-weight: 700;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def _load_sample_file(path: str) -> str | None:
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    return None


def main() -> None:
    st.title("🛡️ LogGuard Dashboard")
    st.caption("MINI SIEM — Security Monitoring & Threat Analysis")

    with st.sidebar:
        st.header("Log Input")
        source_mode = st.radio(
            "Select Log Source",
            ["Use Built-in Sample Logs", "Upload Custom Log Files"],
            index=0,
        )

        auth_text = None
        access_text = None
        firewall_text = None

        if source_mode == "Use Built-in Sample Logs":
            auth_text = _load_sample_file(os.path.join("data", "auth.log"))
            access_text = _load_sample_file(os.path.join("data", "access.log"))
            firewall_text = _load_sample_file(os.path.join("data", "firewall.log"))
            st.success("Loaded sample datasets from `data/`")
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

        st.divider()
        st.header("Detection Thresholds")
        bf_threshold = st.slider("Brute-force failed attempts", min_value=3, max_value=25, value=5)
        bf_window = st.slider("Brute-force window (minutes)", min_value=1, max_value=30, value=5)
        ps_threshold = st.slider("Port-scan unique ports", min_value=5, max_value=50, value=20)
        save_history = st.checkbox("Save run to SQLite history", value=False)

    if not any([auth_text, access_text, firewall_text]):
        st.info("Upload at least one log file (`auth.log`, `access.log`, or `firewall.log`) or select Sample Logs to begin analysis.")
        return

    result = run_analysis_from_contents(
        auth_content=auth_text,
        access_content=access_text,
        firewall_content=firewall_text,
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
    high_risk_alerts = sum(1 for a in alerts if a.get("severity") == "HIGH")

    # Overall Risk Header
    overall = report["overall_risk"]
    st.markdown(
        f"**Overall Risk Status:** <span class='risk-badge-{overall}'>{overall}</span> "
        f"&nbsp;&nbsp;|&nbsp;&nbsp; **Analyzed at:** `{report['generated_at']}`",
        unsafe_allow_html=True,
    )
    st.write("")

    # KPI Row
    col1, col2, col3, col4, col5 = st.columns(5)
    kpis = [
        (col1, "Logs Analyzed", f"{report['total_entries']:,}"),
        (col2, "Unique IPs", f"{report['unique_ips']:,}"),
        (col3, "Failed Logins", f"{report['failed_login_attempts']:,}"),
        (col4, "Suspicious Events", f"{len(alerts):,}"),
        (col5, "High-Risk Alerts", f"{high_risk_alerts:,}"),
    ]
    for col, label, value in kpis:
        with col:
            st.markdown(
                f"<div class='kpi-card'><div class='kpi-label'>{label}</div>"
                f"<div class='kpi-value'>{value}</div></div>",
                unsafe_allow_html=True,
            )

    st.write("")

    # Charts Row
    chart_col1, chart_col2 = st.columns(2)

    with chart_col1:
        st.subheader("Threat Distribution")
        if ip_risks:
            risk_df = pd.DataFrame(ip_risks)
            dist = risk_df["risk_level"].value_counts().reindex(["HIGH", "MEDIUM", "LOW"], fill_value=0).reset_index()
            dist.columns = ["Risk Level", "Count"]
            fig_dist = px.pie(
                dist,
                names="Risk Level",
                values="Count",
                hole=0.55,
                color="Risk Level",
                color_discrete_map={"HIGH": "#EF4444", "MEDIUM": "#F59E0B", "LOW": "#10B981"},
                template="plotly_dark",
            )
            fig_dist.update_layout(
                paper_bgcolor="#111827",
                plot_bgcolor="#111827",
                margin=dict(t=20, b=20, l=20, r=20),
            )
            st.plotly_chart(fig_dist, use_container_width=True)
        else:
            st.info("No IP records available for chart.")

    with chart_col2:
        st.subheader("Top Suspicious IP Addresses")
        if ip_risks:
            top_df = pd.DataFrame(ip_risks)
            top_df = top_df[top_df["risk_score"] > 0].head(10)
            if not top_df.empty:
                fig_ips = px.bar(
                    top_df.sort_values("risk_score", ascending=True),
                    x="risk_score",
                    y="ip",
                    orientation="h",
                    color="risk_level",
                    color_discrete_map={"HIGH": "#EF4444", "MEDIUM": "#F59E0B", "LOW": "#10B981"},
                    labels={"risk_score": "Risk Score", "ip": "IP Address", "risk_level": "Risk Level"},
                    template="plotly_dark",
                )
                fig_ips.update_layout(
                    paper_bgcolor="#111827",
                    plot_bgcolor="#111827",
                    margin=dict(t=20, b=20, l=20, r=20),
                )
                st.plotly_chart(fig_ips, use_container_width=True)
            else:
                st.success("No suspicious IPs detected above threshold.")
        else:
            st.info("No IP records available.")

    # Alerts Table
    st.subheader("Recent Security Alerts")
    if alerts:
        alerts_df = pd.DataFrame(alerts)[["ip", "detection", "severity", "reason", "timestamp"]]
        st.dataframe(alerts_df, use_container_width=True, hide_index=True)
    else:
        st.success("No security alerts triggered.")

    # IP Risk Summary Table
    st.subheader("IP Risk Classification Summary")
    if ip_risks:
        st.dataframe(pd.DataFrame(ip_risks), use_container_width=True, hide_index=True)

    # Report Downloads
    st.subheader("Export Security Reports")
    dl_col1, dl_col2 = st.columns(2)
    txt_report = format_txt_report(report)
    csv_report = pd.DataFrame(ip_risks).to_csv(index=False) if ip_risks else ""

    with dl_col1:
        st.download_button(
            label="📄 Download TXT Security Report",
            data=txt_report,
            file_name="security_report.txt",
            mime="text/plain",
            use_container_width=True,
        )
    with dl_col2:
        st.download_button(
            label="📊 Download CSV Security Report",
            data=csv_report,
            file_name="security_report.csv",
            mime="text/csv",
            use_container_width=True,
        )

    # Optional SQLite Analysis History
    with st.expander("Analysis History (SQLite)"):
        history_rows = get_analysis_history(os.path.join("reports", "history.db"))
        if history_rows:
            st.dataframe(pd.DataFrame(history_rows), use_container_width=True, hide_index=True)
        else:
            st.caption("No saved history runs yet. Enable 'Save run to SQLite history' in the sidebar to record runs.")

    st.divider()
    st.caption(
        "Disclaimer: LogGuard detects suspicious patterns for educational and authorized cybersecurity monitoring. "
        "Alerts indicate potential suspicious activity and do not prove that an attack succeeded."
    )


if __name__ == "__main__":
    main()
