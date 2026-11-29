
from pyhunter.intelligence.feed_loader import load_ioc_feed
from pyhunter.intelligence.ioc_matcher import (
    build_ioc_index,
    match_event_iocs,
)
from pyhunter.intelligence.enricher import enrich_alerts


def test_load_ioc_feed():
    feed = load_ioc_feed("data/intelligence/iocs.json")

    assert feed["feed_name"] == "PyHunter Local Test Intelligence Feed"
    assert len(feed["indicators"]) == 2


def test_match_ip():
    indicators = [
        {
            "indicator": "198.51.100.23",
            "type": "ip",
            "threat_type": "simulated_malicious_ip",
            "confidence": 90,
            "source": "Test",
        }
    ]

    index = build_ioc_index(indicators)

    event = {
        "source_ip": "198.51.100.23",
        "destination_ip": "192.168.1.10",
        "metadata": {},
    }

    matches = match_event_iocs(event, index)

    assert len(matches) == 1
    assert matches[0]["matched_field"] == "source_ip"


def test_match_domain():
    indicators = [
        {
            "indicator": "suspicious-example.test",
            "type": "domain",
            "threat_type": "simulated_phishing_domain",
            "confidence": 85,
            "source": "Test",
        }
    ]

    index = build_ioc_index(indicators)

    event = {
        "source_ip": None,
        "destination_ip": None,
        "metadata": {
            "dns_query": "SUSPICIOUS-EXAMPLE.TEST."
        },
    }

    matches = match_event_iocs(event, index)

    assert len(matches) == 1
    assert matches[0]["matched_field"] == "dns_query"


def test_no_ioc_match():
    index = build_ioc_index([])

    event = {
        "source_ip": "192.168.1.20",
        "destination_ip": "192.168.1.10",
        "metadata": {},
    }

    assert match_event_iocs(event, index) == []


def test_enrich_alert():
    events = [
        {
            "event_id": "event-001",
            "source_ip": "198.51.100.23",
            "destination_ip": None,
            "metadata": {},
        }
    ]

    alerts = [
        {
            "alert_id": "alert-001",
            "rule_id": "PYH-001",
            "title": "Possible SSH brute-force activity",
            "description": "Repeated failed logins.",
            "severity": "high",
            "related_event_ids": ["event-001"],
        }
    ]

    indicators = [
        {
            "indicator": "198.51.100.23",
            "type": "ip",
            "threat_type": "simulated_malicious_ip",
            "confidence": 90,
            "source": "Test",
        }
    ]

    enriched = enrich_alerts(alerts, events, indicators)

    assert len(enriched) == 1
    assert enriched[0]["threat_intelligence"]["enriched"] is True
    assert len(enriched[0]["ioc_matches"]) == 1


def test_enrich_alert_without_match():
    events = [
        {
            "event_id": "event-002",
            "source_ip": "192.168.1.20",
            "destination_ip": None,
            "metadata": {},
        }
    ]

    alerts = [
        {
            "alert_id": "alert-002",
            "rule_id": "PYH-001",
            "title": "Test alert",
            "description": "Test",
            "severity": "high",
            "related_event_ids": ["event-002"],
        }
    ]

    enriched = enrich_alerts(alerts, events, [])

    assert enriched[0]["threat_intelligence"]["enriched"] is False
    assert enriched[0]["ioc_matches"] == []

