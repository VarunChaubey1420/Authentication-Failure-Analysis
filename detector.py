import pandas as pd


def analyze_logs(df, threshold=5):
    alerts = []

    failed_logs = df[
        (df["event_type"] == "LOGIN") &
        (df["status"] == "FAILED")
    ]

    ip_counts = failed_logs.groupby("ip_address").size()

    for ip, count in ip_counts.items():
        if count >= threshold:
            score = 40 if count < 10 else 70 if count < 15 else 100
            severity = "MEDIUM" if score == 40 else "HIGH" if score == 70 else "CRITICAL"

            alerts.append({
                "alert_type": "Repeated Login Failures",
                "ip_address": ip,
                "username": "Multiple/Unknown",
                "attempts": count,
                "risk_score": score,
                "severity": severity,
                "description": f"{count} failed login attempts from {ip}"
            })

    user_counts = failed_logs.groupby("username").size()

    for username, count in user_counts.items():
        if count >= threshold:
            score = 40 if count < 10 else 70 if count < 15 else 100
            severity = "MEDIUM" if score == 40 else "HIGH" if score == 70 else "CRITICAL"

            alerts.append({
                "alert_type": "Account Targeting",
                "ip_address": "Multiple/Unknown",
                "username": username,
                "attempts": count,
                "risk_score": score,
                "severity": severity,
                "description": f"{count} failed login attempts against {username}"
            })

    lockouts = df[
        (df["event_type"] == "ACCOUNT_LOCKED") &
        (df["status"] == "LOCKED")
    ]

    for _, row in lockouts.iterrows():
        alerts.append({
            "alert_type": "Account Lockout",
            "ip_address": row["ip_address"],
            "username": row["username"],
            "attempts": 0,
            "risk_score": 30,
            "severity": "HIGH",
            "description": f"Account {row['username']} was locked"
        })

    successful_logs = df[
        (df["event_type"] == "LOGIN") &
        (df["status"] == "SUCCESS")
    ]

    for _, success in successful_logs.iterrows():
        previous_failures = failed_logs[
            (failed_logs["ip_address"] == success["ip_address"]) &
            (failed_logs["username"] == success["username"]) &
            (failed_logs["timestamp"] < success["timestamp"])
        ]

        if len(previous_failures) >= threshold:
            alerts.append({
                "alert_type": "Suspicious Successful Login",
                "ip_address": success["ip_address"],
                "username": success["username"],
                "attempts": len(previous_failures),
                "risk_score": 90,
                "severity": "CRITICAL",
                "description": f"Successful login after {len(previous_failures)} failures"
            })

    return pd.DataFrame(alerts)