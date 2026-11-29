
from pyhunter.intelligence.context_engine import (
    enrich_threat_context,
)
from pyhunter.intelligence.correlation_engine import (
    correlate_alert,
)
from pyhunter.intelligence.risk_scorer import (
    calculate_risk_score,
)
from pyhunter.intelligence.attack_mapper import (
    map_alert_to_attack,
)
from pyhunter.intelligence.recommendations import (
    generate_recommendations,
)


def sample_events():
    return [
        {
            "event_id": "event-001",
            "timestamp": "2026-11-15T10:00:00Z",
            "source_type": "pcap",
            "event_category": "network",
            "source_ip": "198.51.100.23",
        },
        {
            "event_id": "event-002",
            "timestamp": "2026-11-15T10:02:00Z",
            "source_type": "linux_auth",
            "event_category": "authentication",
            "source_ip": "198.51.100.23",
        },
        {
            "event_id": "event-003",
            "timestamp": "2026-11-15T10:04:00Z",
            "source_type": "windows_evtx",
            "event_category": "authentication",
            "source_ip": "198.51.100.23",
        },
    ]


def sample_alert():
    return {
        "alert_id": "alert-001",
        "rule_id": "PYH-001",
        "title": "Possible SSH brute-force activity",
        "description": "Repeated failed SSH logins.",
        "severity": "high",
        "source_ip": "198.51.100.23",
        "event_count": 5,
        "related_event_ids": ["event-002"],
        "ioc_matches": [
            {
                "indicator": "198.51.100.23",
                "type": "ip",
                "confidence": 90,
                "source_reliability": 0.95,
                "source": "Test Feed",
            }
        ],
        "threat_intelligence": {
            "enriched": True,
            "matched_indicators": 1,
        },
    }


def test_cross_source_correlation():
    result = correlate_alert(
        sample_alert(),
        sample_events(),
        window_minutes=10,
    )

    assert result["correlated"] is True
    assert result["source_count"] == 3
    assert len(result["event_ids"]) == 3


def test_attack_mapping():
    result = map_alert_to_attack(sample_alert())

    assert result["mapped"] is True
    assert result["techniques"][0]["technique_id"] == "T1110"


def test_risk_score():
    alert = sample_alert()
    alert["correlation"] = {
        "correlated": True,
        "source_count": 3,
        "event_count": 3,
    }

    result = calculate_risk_score(alert)

    assert 0 <= result["score"] <= 100
    assert result["level"] == "critical"
    assert result["is_probability"] is False
    assert len(result["breakdown"]) == 4


def test_risk_score_without_ioc():
    alert = {
        "severity": "medium",
        "ioc_matches": [],
        "correlation": {
            "source_count": 1,
            "event_count": 1,
        },
    }

    result = calculate_risk_score(alert)

    assert result["score"] == 30
    assert result["level"] == "low"


def test_recommendations():
    recommendations = generate_recommendations(
        sample_alert()
    )

    assert len(recommendations) > 0
    assert any(
        "SSH" in item
        for item in recommendations
    )


def test_full_context_engine():
    results = enrich_threat_context(
        [sample_alert()],
        sample_events(),
    )

    assert len(results) == 1

    alert = results[0]

    assert "correlation" in alert
    assert "attack_mapping" in alert
    assert "risk_assessment" in alert
    assert "recommendations" in alert

    assert alert["correlation"]["correlated"] is True
    assert alert["attack_mapping"]["mapped"] is True
    assert alert["risk_assessment"]["score"] == 86

