import pandas as pd
from detector import analyze_logs


def create_logs(data):
    return pd.DataFrame(data, columns=[
        "timestamp",
        "username",
        "ip_address",
        "event_type",
        "status"
    ])


def test_repeated_ip_failures():
    data = [
        ["2026-11-27 08:00:00", "user1", "192.168.1.10", "LOGIN", "FAILED"],
        ["2026-11-27 08:01:00", "user1", "192.168.1.10", "LOGIN", "FAILED"],
        ["2026-11-27 08:02:00", "user1", "192.168.1.10", "LOGIN", "FAILED"],
        ["2026-11-27 08:03:00", "user1", "192.168.1.10", "LOGIN", "FAILED"],
        ["2026-11-27 08:04:00", "user1", "192.168.1.10", "LOGIN", "FAILED"],
    ]

    df = create_logs(data)
    alerts = analyze_logs(df)

    assert not alerts.empty
    assert "Repeated Login Failures" in alerts["alert_type"].values


def test_account_lockout():
    data = [
        ["2026-11-27 08:00:00", "user1", "192.168.1.10", "ACCOUNT_LOCKED", "LOCKED"],
    ]

    df = create_logs(data)
    alerts = analyze_logs(df)

    assert "Account Lockout" in alerts["alert_type"].values


def test_no_alert_for_small_failure_count():
    data = [
        ["2026-11-27 08:00:00", "user1", "192.168.1.10", "LOGIN", "FAILED"],
        ["2026-11-27 08:01:00", "user1", "192.168.1.10", "LOGIN", "FAILED"],
    ]

    df = create_logs(data)
    alerts = analyze_logs(df)

    assert alerts.empty


def test_risk_score():
    data = [
        ["2026-11-27 08:00:00", "user1", "192.168.1.10", "LOGIN", "FAILED"],
        ["2026-11-27 08:01:00", "user1", "192.168.1.10", "LOGIN", "FAILED"],
        ["2026-11-27 08:02:00", "user1", "192.168.1.10", "LOGIN", "FAILED"],
        ["2026-11-27 08:03:00", "user1", "192.168.1.10", "LOGIN", "FAILED"],
        ["2026-11-27 08:04:00", "user1", "192.168.1.10", "LOGIN", "FAILED"],
    ]

    df = create_logs(data)
    alerts = analyze_logs(df)

    ip_alert = alerts[alerts["alert_type"] == "Repeated Login Failures"]

    assert ip_alert.iloc[0]["risk_score"] == 40