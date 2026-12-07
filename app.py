
from io import BytesIO
from pathlib import Path
import sqlite3
import pandas as pd
import plotly.express as px
import streamlit as st


from src.anomaly_detector import (
    DEFAULT_CONFIG,
    INPUT_COLUMNS,
    DetectionConfig,
    analyze_file,
)

from src.attack_timeline import (
    reconstruct_attack_timeline,
    reconstruct_account_attack_timeline,
)

from src.incident_intelligence import generate_incident_summary
def init_database():
    conn = sqlite3.connect("traceshield.db")
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS investigation_notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT UNIQUE,
            notes TEXT,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()


init_database()

SAMPLE_PATH = Path("data/attack_simulation.csv")
CONFIG = DEFAULT_CONFIG
EVENT_COLUMNS = [
    *INPUT_COLUMNS,
    "risk_score",
    "threat_status",
    "rule_severity",
    "ml_status",
    "alert_status",
    "risk_reasons",
]

ACCENT = "#6744CC"
SEVERITY_COLORS = {
    "Low": "#197B74",
    "Moderate": "#8671D5",
    "High": "#CF742A",
    "Critical": "#B9325C",
}
PAGE_DESCRIPTIONS = {
    "Overview": "Track authentication activity and see which events need attention.",
    "Threat Monitor": "Investigate elevated-risk events and review their ML classifications.",
    "User Activity": "Compare login volume, failed attempts, and risk across accounts.",
    "Incident Intelligence": "Reconstruct attack incidents, understand threats, and get actionable security recommendations.",
}

THEME = """
<style>
.stApp {
    background: radial-gradient(ellipse at top right, #EEE6FF, transparent 42%),
                #F8F7FC;
}
[data-testid="stHeader"] {
    background: transparent;
}
[data-testid="stSidebar"] {
    background: #EFEBFA;
    border-right: 1px solid #DDD5F0;
}
.block-container {
    max-width: 1440px;
    padding-top: 3rem;
    padding-bottom: 2rem;
}
.st-key-page_banner {
    background: linear-gradient(110deg, #30205A, #503392 70%, #6548AF);
    border-radius: 22px;
    padding: clamp(1.2rem, 3vw, 2.2rem);
    margin-bottom: 0.75rem;
    box-shadow: 0 12px 28px rgba(48, 32, 90, 0.14);
}
.st-key-page_banner h1,
.st-key-page_banner p {
    color: #FFFFFF;
}
.st-key-page_banner [data-testid="stCaptionContainer"] p {
    color: #E8DEFF;
}
[data-testid="stMetric"] {
    background: #FFFFFF;
    border: 1px solid #E5DFF3;
    border-top: 3px solid #9176EC;
    border-radius: 14px;
    padding: 0.85rem 1rem;
}
[data-testid="stMetricLabel"],
[data-testid="stMetricValue"] {
    color: #28213B;
}
[data-testid="stMetricValue"] {
    font-size: clamp(1.45rem, 2.5vw, 2.1rem);
    font-weight: 750;
}
[data-testid="stPlotlyChart"] {
    background: #FFFFFF;
    border: 1px solid #E5DFF3;
    border-radius: 16px;
    padding: 0.4rem;
    box-sizing: border-box;
}
.st-key-report_export button {
    background: #6744CC;
    border-color: #6744CC;
    color: #FFFFFF;
}
.st-key-report_export button:hover {
    background: #5132B0;
    border-color: #5132B0;
    color: #FFFFFF;
}
</style>
"""


@st.cache_data(scope="session", max_entries=1, show_spinner=False)
def analyze_csv(
    csv_bytes: bytes, config: DetectionConfig = CONFIG
) -> tuple[pd.DataFrame, bytes]:

    logs = analyze_file(BytesIO(csv_bytes), config)

    # Generate HTML analysis report
    html_report = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <title>TraceShield - Security Analysis Report</title>

        <style>
            body {{
                font-family: Arial, sans-serif;
                margin: 35px;
                background: #f5f3fa;
                color: #28213B;
            }}

            .header {{
                background: linear-gradient(120deg, #38216B, #6845B8);
                color: white;
                padding: 30px;
                border-radius: 12px;
            }}

            h1 {{
                margin-bottom: 8px;
            }}

            .summary {{
                background: white;
                padding: 20px;
                margin-top: 20px;
                border-radius: 10px;
            }}

            table {{
                width: 100%;
                border-collapse: collapse;
                background: white;
                margin-top: 20px;
            }}

            th, td {{
                border: 1px solid #ddd;
                padding: 10px;
                text-align: left;
            }}

            th {{
                background: #493080;
                color: white;
            }}

            tr:nth-child(even) {{
                background: #f2eff8;
            }}

            .footer {{
                margin-top: 25px;
                color: #777;
                font-size: 12px;
            }}
        </style>
    </head>

    <body>

        <div class="header">
            <h1>TraceShield</h1>
            <h2>Security Analysis Report</h2>
            <p>Intelligent Security Log Analysis</p>
        </div>

        <div class="summary">
            <h2>Analysis Overview</h2>

            <p><strong>Total Analyzed Events:</strong> {len(logs):,}</p>

            <p><strong>Report Generated:</strong>
            {pd.Timestamp.now().strftime("%d-%m-%Y %H:%M:%S")}</p>

            <p><strong>Excluded Rows:</strong>
            {logs.attrs.get("discarded_rows", 0)}</p>
        </div>

        <h2>Analyzed Security Events</h2>

        {logs.to_html(index=False, escape=True, border=0)}

        <div class="footer">
            <p>Generated by TraceShield Security Intelligence.</p>
            <p>This report is intended for security investigation purposes.</p>
        </div>

    </body>
    </html>
    """

    return logs, html_report.encode("utf-8")

def show_chart(figure, title: str, key: str, height: int = 320) -> None:
    figure.update_layout(
        template="plotly_white",
        title={"text": title, "x": 0.04, "xanchor": "left"},
        height=height,
        paper_bgcolor="#FFFFFF",
        plot_bgcolor="#FFFFFF",
        font={"color": "#28213B", "family": "system-ui, sans-serif"},
        margin={"l": 24, "r": 24, "t": 58, "b": 28},
    )
    figure.update_xaxes(gridcolor="#EEE9F7", zeroline=False)
    figure.update_yaxes(gridcolor="#EEE9F7", zeroline=False, automargin=True)
    st.plotly_chart(figure, key=key, theme=None, config={"displayModeBar": False})


def show_events(rows: pd.DataFrame, empty_message: str) -> None:
    if rows.empty:
        st.info(empty_message)
        return

    st.dataframe(
        rows.loc[:, EVENT_COLUMNS],
        hide_index=True,
        column_config={
            "timestamp": st.column_config.DatetimeColumn("Time (UTC)"),
            "username": "Username",
            "ip_address": "IP address",
            "status": "Login status",
            "risk_score": st.column_config.NumberColumn("Risk score", format="%d"),
            "threat_status": "Severity",
            "rule_severity": "Rule severity",
            "ml_status": "ML classification",
            "alert_status": "Action",
            "risk_reasons": "Scored evidence",
        },
    )


def summarize(
    logs: pd.DataFrame, group_by: str, distinct: str, count_label: str
) -> pd.DataFrame:
    summary = (
        logs.groupby(group_by, dropna=False)
        .agg(
            total_events=("status", "size"),
            failed_logins=("failed", "sum"),
            average_risk=("risk_score", "mean"),
            **{count_label: (distinct, "nunique")},
        )
        .reset_index()
    )
    summary["average_risk"] = summary["average_risk"].round(1)
    return summary.sort_values(
        ["failed_logins", "average_risk", group_by],
        ascending=[False, False, True],
    )


def show_failure_chart(
    summary: pd.DataFrame, group_by: str, title: str, key: str
) -> None:
    top_groups = summary.head(12).iloc[::-1]
    figure = px.bar(
        top_groups,
        x="failed_logins",
        y=group_by,
        orientation="h",
        color_discrete_sequence=[ACCENT],
        labels={"failed_logins": "Failed logins", group_by: "Source"},
    )
    figure.update_yaxes(title_text=None, type="category")
    show_chart(figure, title, key, height=350)



def overview(logs: pd.DataFrame) -> None:

    # KPI Metrics
    metrics = {
        "Login Events": len(logs),
        "Failed Logins": int(logs["failed"].sum()),
        "ML Anomalies": int(logs["anomaly"].eq(-1).sum()),
        "High / Critical": int(
            logs["threat_status"].isin(["High", "Critical"]).sum()
        ),
        "IPs to Review": logs.loc[
            logs["ip_review"], "ip_address"
        ].nunique(),
    }

    # Display KPI Cards
    for start in range(0, len(metrics), 3):
        columns = st.columns(3)

        for column, (label, value) in zip(
            columns, list(metrics.items())[start:start + 3]
        ):
            column.metric(label, f"{value:,}")

    st.divider()

    # Login Timeline and Threat Severity
    timeline_column, severity_column = st.columns([3, 2])

    with timeline_column:

        timestamps = logs["timestamp"]

        span = (
            timestamps.max().to_pydatetime(warn=False)
            - timestamps.min().to_pydatetime(warn=False)
        )

        if span.days >= 90:
            frequency, bucket_label = "MS", "month"
        elif span.days >= 7:
            frequency, bucket_label = "D", "day"
        elif span.total_seconds() >= 6 * 60 * 60:
            frequency, bucket_label = "h", "hour"
        else:
            frequency, bucket_label = "min", "minute"

        timeline = (
            logs.resample(frequency, on="timestamp")
            .size()
            .reset_index(name="Events")
        )

        figure = px.line(
            timeline,
            x="timestamp",
            y="Events",
            markers=len(timeline) <= 40,
            color_discrete_sequence=[ACCENT],
            labels={"timestamp": "Time"},
        )

        figure.update_traces(line_width=3)

        show_chart(
            figure,
            f"Login Events by {bucket_label}",
            "login_timeline",
        )

    with severity_column:

        counts = (
            logs["threat_status"]
            .value_counts()
            .rename_axis("Severity")
            .reset_index(name="Events")
        )

        figure = px.pie(
            counts,
            names="Severity",
            values="Events",
            color="Severity",
            color_discrete_map=SEVERITY_COLORS,
            hole=0.62,
        )

        figure.update_layout(
            legend={"orientation": "h", "y": -0.12}
        )

        show_chart(
            figure,
            "Threat Severity Distribution",
            "severity_chart",
        )
def threat_monitor(logs: pd.DataFrame) -> None:
    st.subheader("🚨 Threat Monitoring")
    st.caption("Monitor suspicious login events based on severity and risk score.")

    # Filters
    severity_column, score_column = st.columns(2)

    with severity_column:
        severities = st.multiselect(
            "Severity",
            list(SEVERITY_COLORS),
            default=["Moderate", "High", "Critical"],
            key="threat_severity",
        )

    with score_column:
        score = st.slider(
            "Minimum Risk Score",
            0,
            100,
            CONFIG.moderate_score,
            key="threat_score",
        )

    # Filter matching events
    matches = logs.loc[
        logs["threat_status"].isin(severities)
        & logs["risk_score"].ge(score)
    ].sort_values(
        "risk_score",
        ascending=False,
    )

    # Matching event count
    st.divider()
    st.metric("Matching Security Events", f"{len(matches):,}")

    # Security events table
    st.subheader("🔍 Detected Threat Events")

    show_events(
        matches,
        "No events match these filters.",
    )
def user_activity(logs: pd.DataFrame) -> None:
    summary = summarize(logs, "username", "ip_address", "distinct_ips")
    st.dataframe(summary, hide_index=True)
    


def incident_intelligence(logs: pd.DataFrame):
    st.subheader("🧠 Incident Intelligence")

    # =========================================================
    # 1. RECONSTRUCT INCIDENTS
    # =========================================================
    ip_incidents_df = reconstruct_attack_timeline(logs)
    distributed_incidents_df = reconstruct_account_attack_timeline(logs)

    incidents = []

    # IP-based incidents
    if isinstance(ip_incidents_df, pd.DataFrame) and not ip_incidents_df.empty:
        for attack in ip_incidents_df.to_dict("records"):
            incident = generate_incident_summary(attack)
            incident.update(attack)
            incidents.append(incident)

    # Distributed / multi-account incidents
    if isinstance(distributed_incidents_df, pd.DataFrame) and not distributed_incidents_df.empty:
        for attack in distributed_incidents_df.to_dict("records"):
            incident = generate_incident_summary(attack)
            incident.update(attack)
            incidents.append(incident)
    if not incidents:
        st.success("✅ No suspicious incidents reconstructed from the logs.")
        return
    st.write(
        "Reconstructed incidents from suspicious login activity "
        "and correlated attack patterns."
    )
    # =========================================================
    # 2. INCIDENT DISPLAY
    # =========================================================
    for index, incident in enumerate(incidents, start=1):

        attack_type = incident.get("attack_type", "Suspicious Activity")
        incident_severity = incident.get("severity", "Unknown")
        incident_timeline = incident.get("timeline")

        with st.expander(
            f"🚨 Incident {index} | {attack_type} | {incident_severity}",
            expanded=index == 1,
        ):

            # -------------------------------------------------
            # INCIDENT METRICS
            # -------------------------------------------------
            col1, col2, col3 = st.columns(3)

            with col1:
                st.metric(
                    "Severity",
                    incident.get("severity", "Unknown"),
                )

            with col2:
                st.metric(
                    "Risk Score",
                    incident.get("risk_score", 0),
                )

            with col3:
                st.metric(
                    "Failed Attempts",
                    incident.get("failed_attempts", 0),
                )

            col4, col5 = st.columns(2)

            with col4:
                st.metric(
                    "Successful Logins",
                    incident.get("successful_logins", 0),
                )

            with col5:
                st.metric(
                    "Incident Duration",
                    f"{incident.get('duration_minutes', 0)} minutes",
                )

            st.divider()

            # -------------------------------------------------
            # INCIDENT EXPLANATION
            # -------------------------------------------------
            st.markdown("### 📋 Incident Explanation")

            st.write(
                incident.get(
                    "explanation",
                    "No explanation available.",
                )
            )

            # -------------------------------------------------
            # RECOMMENDED RESPONSE
            # -------------------------------------------------
            st.markdown("### 🛡️ Recommended Response")

            recommendations = incident.get("recommendations", [])

            if isinstance(recommendations, str):
                recommendations = [recommendations]

            if recommendations:
                for recommendation in recommendations:
                    st.markdown(f"- {recommendation}")
            else:
                st.info("No recommendations available.")

            st.divider()

            # -------------------------------------------------
            # INVESTIGATION INSIGHTS
            # -------------------------------------------------
            st.markdown("### 🧠 Investigation Insights")

            if incident_timeline is not None and len(incident_timeline) > 0:

                insight_df = pd.DataFrame(incident_timeline)

                failed_events = 0
                successful_events = 0

                if "status" in insight_df.columns:
                    status_values = (
                        insight_df["status"]
                        .astype(str)
                        .str.lower()
                    )

                    failed_events = int(status_values.eq("failed").sum())
                    successful_events = int(status_values.eq("success").sum())

                insight_messages = []

                if failed_events >= 5:
                    insight_messages.append(
                        f"⚠️ {failed_events} failed login attempts "
                        "were observed in this incident."
                    )

                if failed_events >= 5 and successful_events > 0:
                    insight_messages.append(
                        "🚨 Failed login attempts were followed by a successful "
                        "login. This pattern may indicate a compromised account "
                        "and requires investigation."
                    )

                if successful_events > 0 and failed_events == 0:
                    insight_messages.append(
                        "ℹ️ A successful login was observed without recorded "
                        "failed attempts in this incident timeline."
                    )

                if failed_events > 0 and successful_events == 0:
                    insight_messages.append(
                        "🔎 Failed login activity was observed without a "
                        "recorded successful login."
                    )

                if "username" in insight_df.columns:
                    affected_users = (
                        insight_df["username"]
                        .dropna()
                        .astype(str)
                        .unique()
                    )

                    if len(affected_users) == 1:
                        insight_messages.append(
                            f"👤 Activity is associated with account: "
                            f"{affected_users[0]}."
                        )

                    elif len(affected_users) > 1:
                        insight_messages.append(
                            f"👥 This incident involves "
                            f"{len(affected_users)} distinct accounts."
                        )

                if insight_messages:
                    for message in insight_messages:
                        st.markdown(message)
                else:
                    st.info(
                        "Not enough event data to generate investigation insights."
                    )

            else:
                st.info(
                    "Incident timeline is unavailable for insight generation."
                )

            st.divider()

            # -------------------------------------------------
            # SEVERITY AND CONFIDENCE ASSESSMENT
            # -------------------------------------------------
            st.markdown("### 🎯 Severity & Confidence Assessment")

            if incident_timeline is not None and len(incident_timeline) > 0:

                assessment_df = pd.DataFrame(incident_timeline)

                failed_count = 0
                success_count = 0
                max_risk = 0

                if "status" in assessment_df.columns:
                    statuses = (
                        assessment_df["status"]
                        .astype(str)
                        .str.lower()
                    )

                    failed_count = int(statuses.eq("failed").sum())
                    success_count = int(statuses.eq("success").sum())

                if "risk_score" in assessment_df.columns:
                    max_risk = (
                        pd.to_numeric(
                            assessment_df["risk_score"],
                            errors="coerce",
                        )
                        .fillna(0)
                        .max()
                    )

                # Severity calculation
                if failed_count >= 5 and success_count > 0:
                    severity = "HIGH"
                elif failed_count >= 5:
                    severity = "MEDIUM"
                elif max_risk >= 20:
                    severity = "MEDIUM"
                else:
                    severity = "LOW"

                # Evidence confidence
                if failed_count >= 5 and success_count > 0:
                    confidence = "HIGH"
                elif failed_count >= 3 or success_count > 0:
                    confidence = "MODERATE"
                else:
                    confidence = "LOW"

                assessment_col1, assessment_col2 = st.columns(2)

                with assessment_col1:
                    st.metric(
                        "Incident Severity",
                        severity,
                    )

                with assessment_col2:
                    st.metric(
                        "Evidence Confidence",
                        confidence,
                    )

                st.markdown("#### Assessment Reasoning")

                st.write(f"- Failed login events: **{failed_count}**")
                st.write(f"- Successful login events: **{success_count}**")
                st.write(f"- Maximum event risk score: **{max_risk}**")

                if severity == "HIGH":
                    st.warning(
                        "Repeated failed logins followed by a successful login "
                        "indicate a potentially serious account-security incident."
                    )

                elif severity == "MEDIUM":
                    st.info(
                        "Suspicious activity was observed, but additional evidence "
                        "may be required to determine its impact."
                    )

                else:
                    st.success(
                        "The available evidence currently indicates "
                        "a lower-severity event."
                    )

                st.caption(
                    "These are rule-based assessments for investigation support, "
                    "not definitive proof of compromise."
                )

            else:
                st.info(
                    "Insufficient incident data for severity assessment."
                )

            st.divider()

           

            # -------------------------------------------------
            # INCIDENT EVIDENCE DOWNLOAD
            # -------------------------------------------------
            st.markdown("### 🔍 Incident Evidence")

            if incident_timeline is not None and len(incident_timeline) > 0:

                incident_report = pd.DataFrame(incident_timeline)

                # Generate HTML evidence report
                html_content = f"""
                <!DOCTYPE html>
                <html>
                <head>
                    <title>TraceShield Incident Evidence</title>
                    <meta charset="UTF-8">
                    <style>
                        body {{
                            font-family: Arial, sans-serif;
                            margin: 35px;
                            background-color: #f5f7fa;
                            color: #222;
                        }}
                        h1 {{
                            color: #17365D;
                        }}
                        table {{
                            width: 100%;
                            border-collapse: collapse;
                            background: white;
                        }}
                        th, td {{
                            border: 1px solid #ddd;
                            padding: 10px;
                            text-align: left;
                        }}
                        th {{
                            background-color: #17365D;
                            color: white;
                        }}
                        tr:nth-child(even) {{
                            background-color: #f2f2f2;
                        }}
                    </style>
                </head>
                <body>
                    <h1>TraceShield - Incident Evidence</h1>
                    <p><strong>Incident ID:</strong> {index}</p>
                    <p><strong>Generated:</strong> {pd.Timestamp.now()}</p>

                    <h2>Incident Timeline Evidence</h2>

                    {incident_report.to_html(index=False, escape=True)}

                </body>
                </html>
                """

                st.download_button(
                    label="📥 Download Incident Report",
                    data=html_content.encode("utf-8"),
                    file_name=f"TraceShield_Incident_{index}.html",
                    mime="text/html",
                    key=f"incident_download_{index}",
                )

            else:
                st.info("No incident timeline evidence available.")

            st.divider()

            # -------------------------------------------------
            # ACCOUNT-IP CORRELATION
            # -------------------------------------------------
            st.markdown("### 🔗 Account–IP Correlation")

            incident_ips = set()
            incident_accounts = set()

            # Extract source IPs
            source_ips = incident.get("source_ips", [])

            if isinstance(source_ips, str):
                incident_ips.update(
                    ip.strip()
                    for ip in source_ips.split(",")
                    if ip.strip()
                )

            elif isinstance(source_ips, (list, tuple, set)):
                incident_ips.update(
                    str(ip).strip()
                    for ip in source_ips
                    if ip
                )

            single_ip = incident.get("ip_address")

            if single_ip:
                incident_ips.add(str(single_ip).strip())

            # Extract accounts
            targeted_accounts = incident.get("targeted_accounts", [])

            if isinstance(targeted_accounts, str):
                incident_accounts.update(
                    account.strip()
                    for account in targeted_accounts.split(",")
                    if account.strip()
                )

            elif isinstance(targeted_accounts, (list, tuple, set)):
                incident_accounts.update(
                    str(account).strip()
                    for account in targeted_accounts
                    if account
                )

            single_username = incident.get("username")

            if single_username:
                incident_accounts.add(str(single_username).strip())

            # Correlate original logs
            correlated_logs = logs.copy()

            if incident_ips:
                correlated_logs = correlated_logs[
                    correlated_logs["ip_address"]
                    .astype(str)
                    .isin(incident_ips)
                ]

            if incident_accounts:
                correlated_logs = correlated_logs[
                    correlated_logs["username"]
                    .astype(str)
                    .isin(incident_accounts)
                ]

            if not correlated_logs.empty:

                correlation = (
                    correlated_logs
                    .groupby(["username", "ip_address"])
                    .size()
                    .reset_index(name="Event Count")
                    .sort_values(
                        "Event Count",
                        ascending=False,
                    )
                )

                st.dataframe(
                    correlation,
                    hide_index=True,
                    use_container_width=True,
                )

            else:
                st.info("No matching account-IP records found.")

            # Incident metadata
            st.markdown("#### 📌 Incident Details")

            st.write(
                "**Source IP:**",
                incident.get("ip_address", "Unavailable"),
            )

            st.write(
                "**Target Account:**",
                incident.get("username", "Unavailable"),
            )

            st.write(
                "**Targeted Accounts:**",
                incident.get("targeted_accounts", "Unavailable"),
            )

            st.write(
                "**Source IPs:**",
                incident.get("source_ips", "Unavailable"),
            )

            st.write(
                "**Affected Account Count:**",
                incident.get("account_count", "Unavailable"),
            )

            st.write(
                "**Source IP Count:**",
                incident.get("ip_count", "Unavailable"),
            )

            st.write(
                "**Total Events:**",
                incident.get("event_count", "Unavailable"),
            )

            st.write(
                "**Start Time:**",
                incident.get("start_time", "Unavailable"),
            )

            st.write(
                "**End Time:**",
                incident.get("end_time", "Unavailable"),
            )

            st.divider()

            # -------------------------------------------------
            # EVENT TIMELINE
            # -------------------------------------------------
            if incident_timeline is not None and len(incident_timeline) > 0:

                st.markdown("### 🕒 Event Timeline")

                timeline_df = pd.DataFrame(incident_timeline)

                st.dataframe(
                    timeline_df,
                    use_container_width=True,
                    hide_index=True,
                )

                # Timeline visualization
                if "timestamp" in timeline_df.columns:

                    timeline_df["timestamp"] = pd.to_datetime(
                        timeline_df["timestamp"],
                        errors="coerce",
                    )

                    timeline_df = timeline_df.dropna(
                        subset=["timestamp"]
                    )

                    

                # -------------------------------------------------
                # EVENT STATISTICS
                # -------------------------------------------------
                st.markdown("### 📊 Incident Event Statistics")

                stat1, stat2, stat3 = st.columns(3)

                failed_events = 0
                success_events = 0
                average_risk = 0

                if "status" in timeline_df.columns:

                    status_values = (
                        timeline_df["status"]
                        .astype(str)
                        .str.lower()
                    )

                    failed_events = int(
                        status_values.eq("failed").sum()
                    )

                    success_events = int(
                        status_values.eq("success").sum()
                    )

                if "risk_score" in timeline_df.columns:

                    average_risk = (
                        pd.to_numeric(
                            timeline_df["risk_score"],
                            errors="coerce",
                        )
                        .mean()
                    )

                stat1.metric(
                    "Failed Events",
                    failed_events,
                )

                stat2.metric(
                    "Successful Events",
                    success_events,
                )

                stat3.metric(
                    "Average Risk Score",
                    (
                        round(average_risk, 1)
                        if pd.notna(average_risk)
                        else 0
                    ),
                )

            else:
                st.info("No event timeline available for this incident.")
PAGES = {
    "Overview": overview,
    "Threat Monitor": threat_monitor,

    "User Activity": user_activity,
    "Incident Intelligence": incident_intelligence,
}
def main() -> None:
    st.set_page_config(
        page_title="TraceShield | Security Operations",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(THEME, unsafe_allow_html=True)

    with st.sidebar:
        st.subheader("🛡️ TraceShield")
        st.caption("SECURITY OPERATIONS")
        page = st.radio("Workspace", list(PAGES), key="workspace_page")
        st.divider()
        upload = st.file_uploader(
            "Upload security logs",
            type=["csv"],
            key="security_csv",
            help=(
                "Required columns are timestamp, username, ip_address, and status. "
                "Use valid IPv4 or IPv6 addresses and failed or success statuses."
            ),
        )
        export_slot = st.container()
    with st.container(key="page_banner"):
        st.caption("TRACESHIELD / SECURITY INTELLIGENCE")
        st.title(page)
        st.write(PAGE_DESCRIPTIONS[page])

    # Require CSV upload before analysis
    if upload is None:
        st.info(
            "👋 Welcome to TraceShield! "
            "Please upload a security log CSV file to begin analysis."
        )
        return

    try:
        dataset_name = upload.name
        csv_bytes = upload.getvalue()

        with st.spinner("Analyzing security logs..."):
            logs, report = analyze_csv(csv_bytes, CONFIG)

    except (OSError, ValueError) as error:
        st.error(f"Could not analyze the dataset: {error}")
        return

    with export_slot:
        st.divider()
        st.download_button(
            "Download analysis report",
            data=report,
            file_name="TraceShield_Analysis_Report.html",
            mime="text/html",
            key="report_export",
            on_click="ignore",
            width="stretch",
        )

    st.text(f"{dataset_name} · {len(logs):,} analyzed events")
    discarded = logs.attrs.get("discarded_rows", 0)
    if discarded:
        st.warning(
            f"Excluded {discarded:,} rows with invalid timestamps, usernames, "
            "IP addresses, or statuses."
        )
    if logs.attrs.get("ml_note"):
        st.info(logs.attrs["ml_note"])

    PAGES[page](logs)
    st.divider()
    st.caption(
        "Investigation flags identify events for review. "
        "ML labels describe feature patterns relative to this dataset."
    )


if __name__ == "__main__":
    main()
