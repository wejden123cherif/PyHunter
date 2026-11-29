
from pyhunter.intelligence.correlation_engine import correlate_alerts
from pyhunter.intelligence.attack_mapper import map_alert_to_attack
from pyhunter.intelligence.risk_scorer import calculate_risk_score
from pyhunter.intelligence.recommendations import (
    generate_recommendations,
)


def enrich_threat_context(alerts, events):
    """
    Add cross-source correlation, ATT&CK mapping,
    explainable risk scores, and recommendations.
    """

    # First correlate observations across available sources.
    results = correlate_alerts(
        alerts,
        events,
        window_minutes=10,
    )

    final_alerts = []

    for alert in results:
        item = dict(alert)

        # Map detected behavior to ATT&CK.
        item["attack_mapping"] = map_alert_to_attack(item)

        # Calculate explainable risk.
        item["risk_assessment"] = calculate_risk_score(item)

        # Generate investigation guidance.
        item["recommendations"] = generate_recommendations(item)

        final_alerts.append(item)

    return final_alerts

