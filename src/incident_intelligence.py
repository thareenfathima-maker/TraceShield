def generate_incident_summary(attack):
    """
    Generate a human-readable incident intelligence report
    while preserving reconstructed attack evidence.
    """

    attack_type = str(attack.get("attack_type", "Unknown Attack"))

    failed_attempts = int(attack.get("failed_attempts") or 0)
    successful_logins = int(attack.get("successful_logins") or 0)
    max_risk = int(attack.get("max_risk_score") or 0)
    duration = attack.get("duration_minutes") or 0

    explanation = []
    recommendations = []

    # Attack pattern explanation and recommendations
    if "Brute Force with Successful Login" in attack_type:

        explanation.append(
            "Repeated failed login attempts were followed by a successful login. "
            "This may indicate that an attacker eventually obtained valid credentials."
        )

        recommendations.extend([
            "Immediately verify the successful login.",
            "Reset the affected account password if compromise is suspected.",
            "Review the account's activity after the successful login.",
        ])

    elif "Distributed Brute Force" in attack_type:

        explanation.append(
            "Multiple source IP addresses attempted to access the same account. "
            "This pattern may indicate a distributed credential attack."
        )

        recommendations.extend([
            "Temporarily restrict suspicious login activity if appropriate.",
            "Enable multi-factor authentication.",
            "Review authentication activity for the targeted account.",
        ])

    elif "Multi-Account" in attack_type:

        explanation.append(
            "A single source IP attempted to authenticate against multiple accounts. "
            "This pattern may indicate account enumeration or password spraying."
        )

        recommendations.extend([
            "Investigate the source IP.",
            "Review authentication attempts across targeted accounts.",
            "Consider rate limiting or blocking the source where appropriate.",
        ])

    elif "Brute Force" in attack_type:

        explanation.append(
            "Repeated failed authentication attempts were detected against an account."
        )

        recommendations.extend([
            "Review the targeted account.",
            "Apply login rate limiting.",
            "Monitor for subsequent successful authentication.",
        ])

    else:

        explanation.append(
            "Suspicious authentication activity was detected and requires investigation."
        )

        recommendations.extend([
            "Review the authentication logs.",
            "Investigate the source IP.",
            "Monitor the affected account.",
        ])

    # Severity assessment
    if successful_logins > 0 and failed_attempts >= 3:
        severity = "CRITICAL"

    elif max_risk >= 75:
        severity = "CRITICAL"

    elif max_risk >= 50:
        severity = "HIGH"

    elif max_risk >= 25:
        severity = "MEDIUM"

    else:
        severity = "LOW"

    # Escalation recommendation
    if severity in ["HIGH", "CRITICAL"]:
        recommendations.append(
            "Escalate the incident for immediate security investigation."
        )

    # Preserve incident evidence
    evidence_fields = [
        "ip_address",
        "username",
        "targeted_accounts",
        "source_ips",
        "start_time",
        "end_time",
        "timeline",
        "account_count",
        "ip_count",
        "event_count",
    ]

    evidence = {}

    for field in evidence_fields:
        if field in attack:
            evidence[field] = attack[field]

    # Final incident report
    incident_report = {
        "attack_type": attack_type,
        "severity": severity,
        "failed_attempts": failed_attempts,
        "successful_logins": successful_logins,
        "risk_score": max_risk,
        "duration_minutes": duration,
        "explanation": " ".join(explanation),
        "recommendations": recommendations,
    }

    incident_report.update(evidence)

    return incident_report