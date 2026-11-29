
def generate_recommendations(alert):
    """Generate defensive investigation recommendations."""

    recommendations = []
    rule_id = alert.get("rule_id")

    if rule_id == "PYH-001":
        recommendations.extend([
            "Review SSH authentication logs for the affected account.",
            "Check whether a successful login followed the failures.",
            "Review SSH exposure and authentication configuration.",
            "Investigate other activity originating from the source IP.",
        ])

    elif rule_id == "PYH-002":
        recommendations.extend([
            "Identify which services were contacted by the source.",
            "Review firewall and network monitoring logs.",
            "Check whether the connections were followed by successful sessions.",
            "Investigate whether the scanning activity affected critical assets.",
        ])

    elif rule_id == "PYH-003":
        recommendations.extend([
            "Review Windows Event ID 4625 records.",
            "Check for successful logons from the same source.",
            "Review affected usernames and logon types.",
            "Check whether other Windows systems observed similar activity.",
        ])

    if alert.get("ioc_matches"):
        recommendations.extend([
            "Validate the IOC source, confidence, and last-seen information.",
            "Search available logs for other occurrences of the indicator.",
        ])

    correlation = alert.get("correlation", {})

    if correlation.get("correlated"):
        recommendations.append(
            "Investigate the related observations across all "
            "identified log sources."
        )

    if not recommendations:
        recommendations.append(
            "Review the underlying evidence and validate the alert."
        )

    return list(dict.fromkeys(recommendations))

