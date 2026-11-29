
from pyhunter.detection.engine import run_detection_engine
from pyhunter.detection.rules import (
    detect_ssh_brute_force,
    detect_port_scanning,
    detect_windows_auth_failures,
)


def make_auth_event(
    timestamp,
    source_ip="192.168.1.20",
    source_type="linux_auth",
):
    return {
        "event_id": f"auth-{timestamp}",
        "timestamp": timestamp,
        "source_type": source_type,
        "event_category": "authentication",
        "source_ip": source_ip,
        "username": "root",
        "outcome": "failure",
    }


def test_detect_ssh_brute_force():
    events = [
        make_auth_event(f"2026-11-15T10:15:0{i}Z")
        for i in range(5)
    ]

    alerts = detect_ssh_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "PYH-001"
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["event_count"] == 5


def test_no_ssh_alert_below_threshold():
    events = [
        make_auth_event(f"2026-11-15T10:15:0{i}Z")
        for i in range(4)
    ]

    assert detect_ssh_brute_force(events) == []


def test_detect_port_scan():
    events = []

    for port in range(20, 30):
        events.append({
            "event_id": f"network-{port}",
            "timestamp": "2026-11-15T10:15:01Z",
            "source_type": "pcap",
            "event_category": "network",
            "source_ip": "192.168.1.20",
            "destination_port": port,
        })

    alerts = detect_port_scanning(events)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "PYH-002"
    assert len(alerts[0]["metadata"]["destination_ports"]) == 10


def test_detect_windows_auth_failures():
    events = [
        make_auth_event(
            f"2026-11-15T10:15:0{i}Z",
            source_ip="192.168.1.30",
            source_type="windows_evtx",
        )
        for i in range(5)
    ]

    alerts = detect_windows_auth_failures(events)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "PYH-003"


def test_detection_engine():
    events = [
        make_auth_event(f"2026-11-15T10:15:0{i}Z")
        for i in range(5)
    ]

    alerts = run_detection_engine(events)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "PYH-001"


def test_no_detection_for_successful_login():
    event = make_auth_event("2026-11-15T10:15:01Z")
    event["outcome"] = "success"

    assert detect_ssh_brute_force([event]) == []

