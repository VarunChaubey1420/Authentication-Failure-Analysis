import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt

from log_parser import load_logs
from detector import analyze_logs
from report_generator import generate_summary
from recommendation_engine import get_recommendation


st.set_page_config(
    page_title="AuthGuard | Security Monitor",
    page_icon="🛡️",
    layout="wide"
)

st.markdown("""
<style>
[data-testid="stAppViewContainer"] {
    background-color: #0b1120;
}

[data-testid="stSidebar"] {
    background-color: #111827;
    border-right: 1px solid #263247;
}

.block-container {
    padding-top: 2rem;
    padding-bottom: 2rem;
}

h1, h2, h3 {
    color: #e5e7eb;
}

p, label, span {
    color: #cbd5e1;
}

.metric-card {
    background: linear-gradient(135deg, #172033, #111827);
    padding: 22px;
    border-radius: 15px;
    border: 1px solid #273449;
}

.metric-title {
    color: #94a3b8;
    font-size: 14px;
}

.metric-value {
    color: #38bdf8;
    font-size: 32px;
    font-weight: bold;
}

.section-card {
    background-color: #111827;
    padding: 20px;
    border-radius: 15px;
    border: 1px solid #263247;
}

div[data-testid="stMetric"] {
    background-color: #111827;
    border: 1px solid #263247;
    padding: 15px;
    border-radius: 12px;
}

div[data-testid="stMetricValue"] {
    color: #38bdf8;
}

.stButton button {
    border-radius: 10px;
}

hr {
    border-color: #263247;
}

</style>
""", unsafe_allow_html=True)


def metric_card(title, value):
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-title">{title}</div>
            <div class="metric-value">{value}</div>
        </div>
        """,
        unsafe_allow_html=True
    )


def create_chart():
    plt.rcParams.update({
        "text.color": "#e5e7eb",
        "axes.labelcolor": "#e5e7eb",
        "xtick.color": "#cbd5e1",
        "ytick.color": "#cbd5e1"
    })


st.sidebar.markdown("""
# 🛡️ AuthGuard

### Authentication Security Monitor
""")

st.sidebar.divider()

page = st.sidebar.radio(
    "Navigation",
    [
        "Overview",
        "Security Alerts",
        "IP Investigation",
        "Event Logs",
        "Reports"
    ]
)

st.sidebar.divider()

uploaded_file = st.sidebar.file_uploader(
    "Upload Authentication Logs",
    type=["csv"]
)

st.sidebar.caption("CSV-based security analysis")


if uploaded_file:
    logs = load_logs(uploaded_file)
else:
    logs = load_logs("data/sample_logs.csv")


if logs is None or logs.empty:
    st.error("No valid log records found.")
    st.stop()


alerts = analyze_logs(logs)


total_logs = len(logs)
failed_logins = len(logs[logs["status"] == "FAILED"])
successful_logins = len(logs[logs["status"] == "SUCCESS"])
lockouts = len(logs[logs["status"] == "LOCKED"])
total_alerts = len(alerts)


if page == "Overview":

    st.title("🛡️ AuthGuard Security Dashboard")
    st.caption("Authentication Failure & Account-Lockout Analysis")

    st.divider()

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        metric_card("Total Log Entries", total_logs)

    with col2:
        metric_card("Failed Logins", failed_logins)

    with col3:
        metric_card("Successful Logins", successful_logins)

    with col4:
        metric_card("Security Alerts", total_alerts)

    st.divider()

    col1, col2 = st.columns(2)

    with col1:

        st.subheader("Alert Severity Distribution")

        if not alerts.empty:

            severity_counts = alerts["severity"].value_counts()

            fig, ax = plt.subplots()

            ax.pie(
                severity_counts,
                labels=severity_counts.index,
                autopct="%1.1f%%",
                startangle=90
            )

            ax.set_title("Severity Distribution")

            st.pyplot(fig)

        else:
            st.info("No alerts available.")

    with col2:

        st.subheader("Authentication Status")

        status_counts = logs["status"].value_counts()

        fig, ax = plt.subplots()

        status_counts.plot(
            kind="bar",
            ax=ax
        )

        ax.set_ylabel("Count")
        ax.set_xlabel("Status")
        ax.set_title("Authentication Events")

        st.pyplot(fig)

    st.divider()

    st.subheader("Authentication Activity Timeline")

    timeline = logs.copy()

    timeline["timestamp"] = pd.to_datetime(
        timeline["timestamp"]
    )

    timeline = timeline.set_index("timestamp")

    timeline_counts = timeline.resample("min").size()

    st.line_chart(timeline_counts)

    st.divider()

    st.subheader("Recent Security Alerts")

    if not alerts.empty:

        st.dataframe(
            alerts.head(10),
            use_container_width=True,
            hide_index=True
        )

    else:
        st.success("No suspicious activity detected.")


elif page == "Security Alerts":

    st.title("🚨 Security Alerts")
    st.caption("Review, filter and investigate detected authentication threats.")

    if alerts.empty:

        st.success("No suspicious activity detected.")

    else:

        severity_filter = st.multiselect(
            "Severity",
            alerts["severity"].unique().tolist(),
            default=alerts["severity"].unique().tolist()
        )

        type_filter = st.multiselect(
            "Alert Type",
            alerts["alert_type"].unique().tolist(),
            default=alerts["alert_type"].unique().tolist()
        )

        filtered_alerts = alerts[
            alerts["severity"].isin(severity_filter) &
            alerts["alert_type"].isin(type_filter)
        ]

        st.dataframe(
            filtered_alerts,
            use_container_width=True,
            hide_index=True
        )

        st.metric("Total Alerts", len(filtered_alerts))

        st.divider()

        st.subheader("Alert Investigation")

        if not filtered_alerts.empty:

            selected_alert_index = st.selectbox(
                "Select an alert",
                filtered_alerts.index.tolist(),
                format_func=lambda index: (
                    f"{filtered_alerts.loc[index, 'alert_type']} | "
                    f"{filtered_alerts.loc[index, 'username']} | "
                    f"{filtered_alerts.loc[index, 'severity']}"
                )
            )

            selected_alert = filtered_alerts.loc[selected_alert_index]

            col1, col2, col3 = st.columns(3)

            with col1:
                st.metric(
                    "Severity",
                    selected_alert["severity"]
                )

            with col2:
                st.metric(
                    "Risk Score",
                    selected_alert["risk_score"]
                )

            with col3:
                st.metric(
                    "Attempts",
                    selected_alert["attempts"]
                )

            st.write(f"**Alert Type:** {selected_alert['alert_type']}")
            st.write(f"**Username:** {selected_alert['username']}")
            st.write(f"**IP Address:** {selected_alert['ip_address']}")
            st.write(f"**Description:** {selected_alert['description']}")

            st.divider()

            st.subheader("Recommended Actions")

            recommendations = get_recommendation(
                selected_alert["alert_type"],
                selected_alert["severity"],
                selected_alert["username"],
                selected_alert["ip_address"]
            )

            for recommendation in recommendations:
                st.markdown(f"- {recommendation}")


elif page == "IP Investigation":

    st.title("🌐 IP Investigation")
    st.caption("Investigate authentication activity associated with an IP address.")

    ip_addresses = logs["ip_address"].unique().tolist()

    selected_ip = st.selectbox(
        "Select IP Address",
        ip_addresses
    )

    ip_logs = logs[
        logs["ip_address"] == selected_ip
    ]

    failed = len(
        ip_logs[ip_logs["status"] == "FAILED"]
    )

    successful = len(
        ip_logs[ip_logs["status"] == "SUCCESS"]
    )

    locked = len(
        ip_logs[ip_logs["status"] == "LOCKED"]
    )

    col1, col2, col3 = st.columns(3)

    with col1:
        metric_card("Failed Attempts", failed)

    with col2:
        metric_card("Successful Attempts", successful)

    with col3:
        metric_card("Lockout Events", locked)

    st.divider()

    st.subheader("IP Activity")

    st.dataframe(
        ip_logs,
        use_container_width=True,
        hide_index=True
    )

    st.divider()

    st.subheader(f"Activity for {selected_ip}")

    if not ip_logs.empty:

        activity_counts = ip_logs["status"].value_counts()

        st.bar_chart(activity_counts)


elif page == "Event Logs":

    st.title("📋 Authentication Event Logs")
    st.caption("Search and filter authentication records.")

    status_filter = st.multiselect(
        "Filter Status",
        logs["status"].unique().tolist(),
        default=logs["status"].unique().tolist()
    )

    username_filter = st.multiselect(
        "Filter Username",
        logs["username"].unique().tolist(),
        default=logs["username"].unique().tolist()
    )

    filtered_logs = logs[
        logs["status"].isin(status_filter) &
        logs["username"].isin(username_filter)
    ]

    st.dataframe(
        filtered_logs,
        use_container_width=True,
        hide_index=True
    )

    st.metric(
        "Displayed Events",
        len(filtered_logs)
    )

    st.download_button(
        "Download Filtered Logs",
        filtered_logs.to_csv(index=False),
        file_name="filtered_authentication_logs.csv",
        mime="text/csv"
    )


elif page == "Reports":

    st.title("📑 Security Reports")
    st.caption("Summary of authentication activity and security findings.")

    st.subheader("Automated Threat Summary")

    summary = generate_summary(
        logs,
        alerts
    )

    st.text_area(
        "Analyst Summary",
        summary,
        height=300
    )

    st.download_button(
        "Download Threat Summary",
        summary,
        file_name="threat_summary.txt"
    )

    st.divider()

    st.subheader("Alert Report")

    if not alerts.empty:

        st.dataframe(
            alerts,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "Download Alert Report",
            alerts.to_csv(index=False),
            file_name="security_alerts.csv",
            mime="text/csv"
        )

    else:
        st.success("No alerts to report.")

    st.divider()

    st.subheader("Authentication Log Report")

    st.dataframe(
        logs,
        use_container_width=True,
        hide_index=True
    )

    st.download_button(
        "Download Authentication Logs",
        logs.to_csv(index=False),
        file_name="authentication_logs.csv",
        mime="text/csv"
    )

    st.divider()

    st.subheader("Security Statistics")

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric("Total Events", total_logs)

    with col2:
        st.metric("Failed Logins", failed_logins)

    with col3:
        st.metric("Successful Logins", successful_logins)

    with col4:
        st.metric("Alerts", total_alerts)

    if not alerts.empty:

        st.subheader("Severity Breakdown")

        severity_counts = alerts["severity"].value_counts()

        st.dataframe(
            severity_counts.reset_index(),
            use_container_width=True,
            hide_index=True
        )