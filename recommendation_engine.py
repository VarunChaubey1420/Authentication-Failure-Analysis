def get_recommendation(alert_type, severity, username, ip_address):
    recommendations = {
        "Repeated Login Failures": [
            f"Investigate source IP {ip_address}.",
            "Review authentication logs for patterns and timing.",
            "Consider temporarily restricting the source if activity is confirmed malicious.",
            "Enable or verify rate limiting and MFA."
        ],
        "Account Targeting": [
            f"Review account {username} for suspicious activity.",
            "Check whether the account owner recognizes the login attempts.",
            "Verify MFA is enabled.",
            "Consider a password reset if compromise is suspected."
        ],
        "Account Lockout": [
            f"Review why account {username} was locked.",
            "Verify whether the lockout was caused by legitimate activity.",
            "Check recent authentication activity associated with the account.",
            "Follow organizational account recovery procedures."
        ],
        "Suspicious Successful Login": [
            f"Investigate the successful login to account {username}.",
            f"Review source IP {ip_address} and its preceding failed attempts.",
            "Verify the login with the account owner.",
            "Consider session revocation and credential reset if compromise is confirmed."
        ]
    }

    actions = recommendations.get(
        alert_type,
        ["Review the alert and investigate the associated authentication activity."]
    )

    if severity == "CRITICAL":
        actions.insert(0, "URGENT: Prioritize this alert for immediate investigation.")

    return actions