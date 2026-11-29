
from datetime import datetime, timedelta


def parse_time(value):
    if not value:
        return None

    try:
        text = str(value)

        if text.endswith("Z"):
            text = text[:-1] + "+00:00"

        return datetime.fromisoformat(text)
    except (ValueError, TypeError):
        return None


def correlate_alert(alert, events, window_minutes=10):
    """
    Find events associated with the alert's source IP
    within a configurable time window.

    Only comparable timestamps are correlated.
    """

    source_ip = alert.get("source_ip")

    if not source_ip:
        return {
            "correlated": False,
            "reason": "Alert has no source IP",
            "event_ids": [],
            "source_types": [],
            "event_categories": [],
        }

    related_ids = set(alert.get("related_event_ids", []))

    seed_events = [
        event for event in events
        if event.get("event_id") in related_ids
    ]

    seed_times = [
        parse_time(event.get("timestamp"))
        for event in seed_events
    ]

    seed_times = [value for value in seed_times if value and value.utcoffset() is not None]

    if not seed_times:
        return {
            "correlated": False,
            "reason": "No valid timestamps for correlation",
            "event_ids": sorted(related_ids),
            "source_types": [],
            "event_categories": [],
        }

    correlated_events = []

    for event in events:
        if event.get("source_ip") != source_ip:
            continue

        timestamp = parse_time(event.get("timestamp"))

        if timestamp is None or timestamp.utcoffset() is None:
            continue

        for seed_time in seed_times:
            # Do not compare timezone-aware and naive timestamps.
            if (timestamp.tzinfo is None) != (
                seed_time.tzinfo is None
            ):
                continue

            if abs(timestamp - seed_time) <= timedelta(
                minutes=window_minutes
            ):
                correlated_events.append(event)
                break

    # Remove duplicates by event ID.
    unique_events = {
        event.get("event_id"): event
        for event in correlated_events
        if event.get("event_id")
    }

    results = list(unique_events.values())

    source_types = sorted({
        event.get("source_type")
        for event in results
        if event.get("source_type")
    })

    categories = sorted({
        event.get("event_category")
        for event in results
        if event.get("event_category")
    })

    return {
        "correlated": len(source_types) > 1,
        "reason": (
            "Related activity found across multiple sources"
            if len(source_types) > 1
            else "No cross-source confirmation"
        ),
        "window_minutes": window_minutes,
        "event_ids": sorted(unique_events.keys()),
        "source_types": source_types,
        "event_categories": categories,
        "source_count": len(source_types),
        "event_count": len(results),
    }


def correlate_alerts(alerts, events, window_minutes=10):
    """Add correlation context to every alert."""

    enriched = []

    for alert in alerts:
        item = dict(alert)

        item["correlation"] = correlate_alert(
            item,
            events,
            window_minutes,
        )

        enriched.append(item)

    return enriched

