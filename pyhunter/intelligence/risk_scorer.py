
SEVERITY_BASE = {
    "low": 15,
    "medium": 30,
    "high": 45,
    "critical": 60,
}


def calculate_risk_score(alert):
    """
    Calculate a transparent heuristic risk score.

    This score is an investigation priority, not a probability
    that a system has been compromised.
    """

    breakdown = []

    # 1. Detection severity.
    severity = alert.get("severity", "low").lower()
    base = SEVERITY_BASE.get(severity, 15)

    breakdown.append({
        "factor": "Detection severity",
        "points": base,
        "reason": f"Detection rule severity is {severity}",
    })

    score = base

    # 2. IOC evidence.
    matches = alert.get("ioc_matches", [])

    if matches:
        best_match = max(
            matches,
            key=lambda item: (
                float(item.get("confidence", 0))
                * float(item.get("source_reliability", 0))
            ),
        )

        confidence = float(best_match.get("confidence", 0))
        reliability = float(
            best_match.get("source_reliability", 0)
        )

        ioc_points = round(
            20 * (confidence / 100) * reliability
        )

        score += ioc_points

        breakdown.append({
            "factor": "IOC intelligence",
            "points": ioc_points,
            "reason": (
                f"IOC confidence {confidence}/100; "
                f"source reliability {reliability:.2f}"
            ),
        })

    # 3. Cross-source corroboration.
    correlation = alert.get("correlation", {})
    source_count = correlation.get("source_count", 0)

    corroboration_points = min(
        20,
        max(0, source_count - 1) * 10,
    )

    score += corroboration_points

    breakdown.append({
        "factor": "Cross-source corroboration",
        "points": corroboration_points,
        "reason": (
            f"Evidence observed across {source_count} source type(s)"
        ),
    })

    # 4. Multiple independent observations.
    event_count = correlation.get(
        "event_count",
        alert.get("event_count", 0),
    )

    volume_points = min(
        10,
        max(0, event_count - 1) * 2,
    )

    score += volume_points

    breakdown.append({
        "factor": "Evidence volume",
        "points": volume_points,
        "reason": f"{event_count} related event(s)",
    })

    score = min(100, score)

    if score >= 80:
        level = "critical"
    elif score >= 60:
        level = "high"
    elif score >= 35:
        level = "medium"
    else:
        level = "low"

    return {
        "score": score,
        "level": level,
        "model": "PyHunter Explainable Risk Model v1",
        "is_probability": False,
        "breakdown": breakdown,
    }

