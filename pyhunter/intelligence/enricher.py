
from pyhunter.intelligence.ioc_matcher import (
    build_ioc_index,
    match_event_iocs,
)


def enrich_alerts(alerts, events, indicators):
    """
    Enrich detection alerts using local threat intelligence.

    Each alert is matched against the events referenced by its
    related_event_ids.
    """

    ioc_index = build_ioc_index(indicators)

    events_by_id = {
        event["event_id"]: event
        for event in events
        if event.get("event_id")
    }

    enriched_alerts = []

    for alert in alerts:
        enriched = dict(alert)

        related_ids = alert.get("related_event_ids", [])
        matches_by_key = {}

        for event_id in related_ids:
            event = events_by_id.get(event_id)

            if not event:
                continue

            matches = match_event_iocs(event, ioc_index)

            for match in matches:
                key = (
                    match.get("type"),
                    match.get("indicator"),
                    match.get("matched_field"),
                )
                matches_by_key[key] = match

        matches = list(matches_by_key.values())

        enriched["ioc_matches"] = matches
        enriched["threat_intelligence"] = {
            "enriched": bool(matches),
            "matched_indicators": len(matches),
            "feed_matches": [
                match.get("source", "unknown")
                for match in matches
            ],
        }

        if matches:
            enriched["description"] += (
                f" Threat intelligence matched "
                f"{len(matches)} indicator(s)."
            )

        enriched_alerts.append(enriched)

    return enriched_alerts

