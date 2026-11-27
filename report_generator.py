def generate_summary(logs, alerts):
    failed_logs = logs[
        (logs["event_type"] == "LOGIN") &
        (logs["status"] == "FAILED")
    ]

    successful_logs = logs[
        (logs["event_type"] == "LOGIN") &
        (logs["status"] == "SUCCESS")
    ]

    lockouts = logs[logs["event_type"] == "ACCOUNT_LOCKED"]

    summary = []

    summary.append(f"Total authentication events analysed: {len(logs)}")
    summary.append(f"Failed login attempts: {len(failed_logs)}")
    summary.append(f"Successful logins: {len(successful_logs)}")
    summary.append(f"Account lockout events: {len(lockouts)}")
    summary.append(f"Security alerts generated: {len(alerts)}")

    if alerts.empty:
        summary.append("No suspicious activity was detected by the configured rules.")
    else:
        critical = len(alerts[alerts["severity"] == "CRITICAL"])
        high = len(alerts[alerts["severity"] == "HIGH"])
        medium = len(alerts[alerts["severity"] == "MEDIUM"])

        summary.append(f"Critical alerts: {critical}")
        summary.append(f"High alerts: {high}")
        summary.append(f"Medium alerts: {medium}")

        if critical > 0:
            summary.append("Priority: Investigate critical alerts immediately.")

        if high > 0:
            summary.append("Recommendation: Review high-severity activity.")

        if len(failed_logs) > 0:
            top_ips = failed_logs["ip_address"].value_counts().head(3)

            summary.append("Top sources of failed login attempts:")

            for ip, count in top_ips.items():
                summary.append(f"{ip}: {count} failed attempts")

        if len(lockouts) > 0:
            summary.append("Review locked accounts and determine whether lockouts were expected.")

    return "\n".join(summary)