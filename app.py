import streamlit as st
import pandas as pd
import plotly.express as px

from log_parser import load_logs
from detector import analyze_logs
from report_generator import generate_summary
from recommendation_engine import get_recommendation

st.set_page_config(
    page_title="AuthGuard | Security Monitor",
    page_icon="🔐",
    layout="wide"
)

st.sidebar.title("🔐 AuthGuard")
st.sidebar.caption("Authentication Security Monitor")
st.sidebar.divider()

page = st.sidebar.radio(
    "Navigation",
    ["Overview", "Security Alerts", "IP Investigation", "Event Logs", "Reports"]
)

uploaded_file = st.sidebar.file_uploader("Upload Log CSV", type=["csv"])

if uploaded_file is not None:
    logs = pd.read_csv(uploaded_file)

    required_columns = [
        "timestamp",
        "username",
        "ip_address",
        "event_type",
        "status"
    ]

    if all(column in logs.columns for column in required_columns):
        logs["timestamp"] = pd.to_datetime(logs["timestamp"], errors="coerce")
        logs = logs.dropna(subset=["timestamp"])

        for column in ["username", "ip_address", "event_type", "status"]:
            logs[column] = logs[column].astype(str).str.strip()

        logs["event_type"] = logs["event_type"].str.upper()
        logs["status"] = logs["status"].str.upper()
        logs = logs.sort_values("timestamp").reset_index(drop=True)
    else:
        st.error("Invalid CSV format.")
        st.stop()
else:
    logs = load_logs("data/sample_logs.csv")

alerts = analyze_logs(logs)

failed_logs = logs[
    (logs["event_type"] == "LOGIN") &
    (logs["status"] == "FAILED")
]

successful_logs = logs[
    (logs["event_type"] == "LOGIN") &
    (logs["status"] == "SUCCESS")
]

lockout_logs = logs[logs["event_type"] == "ACCOUNT_LOCKED"]

if page == "Overview":

    st.title("AuthGuard Security Dashboard")
    st.caption("Authentication Failure & Account-Lockout Analysis")

    st.divider()

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Log Entries", len(logs))
    col2.metric("Failed Logins", len(logs[logs["status"] == "FAILED"]))
    col3.metric("Successful Logins", len(logs[logs["status"] == "SUCCESS"]))
    col4.metric("Security Alerts", len(alerts))

    st.divider()

    col1, col2 = st.columns(2)

    with col1:
        st.subheader("Alert Severity Distribution")

        if not alerts.empty:
            severity_counts = alerts["severity"].value_counts()
            st.plotly_chart(
                px.pie(
                    severity_counts,
                    values=severity_counts.values,
                    names=severity_counts.index,
                    hole=0.45
                ),
                use_container_width=True
            )
        else:
            st.info("No alerts detected.")

    with col2:
        st.subheader("Authentication Status")

        status_counts = logs["status"].value_counts()

        st.plotly_chart(
            px.bar(
                status_counts,
                x=status_counts.index,
                y=status_counts.values,
                labels={"x": "Status", "y": "Count"}
            ),
            use_container_width=True
        )

    st.divider()

    st.subheader("Authentication Activity Timeline")

    timeline = logs.copy()
    timeline["date"] = timeline["timestamp"].dt.date

    daily_activity = timeline.groupby(["date", "status"]).size().reset_index(name="count")

    st.plotly_chart(
        px.line(
            daily_activity,
            x="date",
            y="count",
            color="status",
            markers=True,
            labels={"date": "Date", "count": "Events"}
        ),
        use_container_width=True
    )

    st.divider()

    st.subheader("Recent Security Alerts")

    if not alerts.empty:
        st.dataframe(
            alerts.sort_values(by="risk_score", ascending=False).head(5),
            use_container_width=True
        )
    else:
        st.success("No security alerts detected.")
        
elif page == "Security Alerts":

    st.title("Security Alerts")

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

        st.dataframe(filtered_alerts, use_container_width=True)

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

            st.write(f"**Alert Type:** {selected_alert['alert_type']}")
            st.write(f"**Severity:** {selected_alert['severity']}")
            st.write(f"**Username:** {selected_alert['username']}")
            st.write(f"**IP Address:** {selected_alert['ip_address']}")
            st.write(f"**Attempts:** {selected_alert['attempts']}")
            st.write(f"**Risk Score:** {selected_alert['risk_score']}")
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

    st.title("IP Investigation")

    selected_ip = st.selectbox(
        "Select IP Address",
        logs["ip_address"].unique().tolist()
    )

    ip_logs = logs[logs["ip_address"] == selected_ip]

    ip_failed = len(ip_logs[(ip_logs["event_type"] == "LOGIN") & (ip_logs["status"] == "FAILED")])
    ip_success = len(ip_logs[(ip_logs["event_type"] == "LOGIN") & (ip_logs["status"] == "SUCCESS")])
    ip_lockouts = len(ip_logs[ip_logs["event_type"] == "ACCOUNT_LOCKED"])

    col1, col2, col3 = st.columns(3)

    col1.metric("Failed Attempts", ip_failed)
    col2.metric("Successful Attempts", ip_success)
    col3.metric("Lockout Events", ip_lockouts)

    st.divider()

    st.subheader("IP Activity")

    st.dataframe(ip_logs, use_container_width=True)

    st.divider()

    fig = px.scatter(
        ip_logs,
        x="timestamp",
        y="username",
        color="status",
        hover_data=["event_type"],
        title=f"Activity for {selected_ip}"
    )

    st.plotly_chart(fig, use_container_width=True)

elif page == "Event Logs":

    st.title("Authentication Event Logs")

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

    st.dataframe(filtered_logs, use_container_width=True)

    st.metric("Displayed Events", len(filtered_logs))

elif page == "Reports":

    st.title("Security Reports")

    st.subheader("Automated Threat Summary")

    summary = generate_summary(logs, alerts)

    st.text_area(
        "Analyst Summary",
        summary,
        height=300
    )

    st.download_button(
        "Download Threat Summary",
        summary,
        "threat_summary.txt",
        "text/plain"
    )

    st.divider()

    st.subheader("Alert Report")

    if alerts.empty:
        st.info("No alerts available.")
    else:
        st.dataframe(alerts, use_container_width=True)

        alert_csv = alerts.to_csv(index=False).encode("utf-8")

        st.download_button(
            "Download Alerts Report",
            alert_csv,
            "security_alerts.csv",
            "text/csv"
        )

    st.divider()

    st.subheader("Full Log Report")

    log_csv = logs.to_csv(index=False).encode("utf-8")

    st.download_button(
        "Download Authentication Logs",
        log_csv,
        "authentication_logs.csv",
        "text/csv"
    )

    st.divider()

    summary_data = pd.DataFrame({
        "Metric": [
            "Total Events",
            "Failed Logins",
            "Successful Logins",
            "Account Lockouts",
            "Total Alerts"
        ],
        "Value": [
            len(logs),
            len(failed_logs),
            len(successful_logs),
            len(lockout_logs),
            len(alerts)
        ]
    })

    st.subheader("Summary Statistics")

    st.dataframe(summary_data, use_container_width=True)