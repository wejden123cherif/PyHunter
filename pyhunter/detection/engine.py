import logging

from pyhunter.detection.rules import (
    detect_ssh_brute_force,
    detect_port_scanning,
    detect_windows_auth_failures,
    detect_rdp_brute_force,
    detect_suspicious_dns,
)
from pyhunter.detection.rule_config import load_rules

LOGGER = logging.getLogger(__name__)


def run_detection_engine(events, rules_path=None):
    """Run all enabled detection rules against normalized events."""

    alerts = []
    dispatch = {
        "ssh_brute_force": lambda rule: detect_ssh_brute_force(events, rule.threshold, rule.window_minutes),
        "port_scan": lambda rule: detect_port_scanning(events, rule.threshold, rule.window_minutes),
        "windows_auth_failure": lambda rule: detect_windows_auth_failures(events, rule.threshold, rule.window_minutes),
        "rdp_brute_force": lambda rule: detect_rdp_brute_force(events, rule.threshold, rule.window_minutes),
        "dns_entropy": lambda rule: detect_suspicious_dns(events, rule.entropy_threshold, rule.minimum_label_length),
    }
    for rule in load_rules(rules_path):
        if rule.enabled:
            for alert in dispatch[rule.detection_type](rule):
                alert.update(rule_id=rule.rule_id, title=rule.title, severity=rule.severity)
                alert["metadata"].update(
                    detection_type=rule.detection_type,
                    configured_threshold=rule.threshold,
                    configured_window_minutes=rule.window_minutes,
                )
                if rule.detection_type == "dns_entropy":
                    alert["metadata"].update(
                        configured_entropy_threshold=rule.entropy_threshold,
                        configured_minimum_label_length=rule.minimum_label_length,
                    )
                if rule.description:
                    alert["metadata"]["rule_description"] = rule.description
                if rule.technique:
                    alert["metadata"]["mitre_technique"] = rule.technique
                alerts.append(alert)

    # Remove duplicate alerts generated from overlapping windows.
    unique_alerts = {}
    for alert in alerts:
        key = (alert["rule_id"], alert["source_ip"])
        if alert["rule_id"] == "PYH-005":
            key += (alert.get("metadata", {}).get("dns_query"), tuple(alert.get("related_event_ids", [])))
        existing = unique_alerts.get(key)

        if existing is None or (
            alert["event_count"] > existing["event_count"]
        ):
            unique_alerts[key] = alert

    results = list(unique_alerts.values())

    LOGGER.info("Detection completed: %s alert(s)", len(results))

    return results

