
from datetime import datetime, timezone

import pytest

from pyhunter.normalization.event_normalizer import (
    normalize_ip,
    normalize_timestamp,
    normalize_event,
    normalize_events,
)


def test_normalize_ip():
    assert normalize_ip("192.168.1.20") == "192.168.1.20"
    assert normalize_ip("invalid-ip") is None
    assert normalize_ip(None) is None


def test_normalize_timestamp_utc():
    timestamp, tz = normalize_timestamp(
        "2026-11-15T10:15:01Z"
    )

    assert timestamp == "2026-11-15T10:15:01Z"
    assert tz == "UTC"


def test_normalize_timestamp_unknown_timezone():
    timestamp, tz = normalize_timestamp(
        "2026-11-15T10:15:01"
    )

    assert timestamp == "2026-11-15T10:15:01"
    assert tz == "unknown"


def test_normalize_timestamp_datetime():
    dt = datetime(
        2026, 11, 15, 10, 15, 1,
        tzinfo=timezone.utc,
    )

    timestamp, tz = normalize_timestamp(dt)

    assert timestamp == "2026-11-15T10:15:01Z"
    assert tz == "UTC"


def test_normalize_pcap_event():
    event = {
        "timestamp": "2026-11-15T10:15:01Z",
        "src_ip": "192.168.1.20",
        "dst_ip": "192.168.1.10",
        "src_port": 50000,
        "dst_port": 22,
        "protocol": "TCP",
        "tcp_flags": "S",
    }

    normalized = normalize_event(event, "pcap")

    assert normalized["source_type"] == "pcap"
    assert normalized["event_category"] == "network"
    assert normalized["source_ip"] == "192.168.1.20"
    assert normalized["destination_port"] == 22
    assert normalized["protocol"] == "TCP"
    assert normalized["raw_event"] == event


def test_normalize_authlog_event():
    event = {
        "timestamp": "2026-11-15T10:15:01",
        "hostname": "ubuntu",
        "username": "root",
        "source_ip": "192.168.1.20",
        "port": 55221,
        "result": "authentication_failure",
        "process": "sshd",
        "line_number": 1,
    }

    normalized = normalize_event(event, "authlog")

    assert normalized["source_type"] == "linux_auth"
    assert normalized["username"] == "root"
    assert normalized["outcome"] == "failure"
    assert normalized["source_ip"] == "192.168.1.20"
    assert normalized["timestamp_timezone"] == "unknown"


def test_normalize_evtx_event():
    event = {
        "event_id": 4625,
        "timestamp": "2026-11-15T10:15:01Z",
        "computer": "WIN10-PC",
        "username": "administrator",
        "ip_address": "192.168.1.30",
        "logon_type": "10",
        "status": "0xC000006D",
    }

    normalized = normalize_event(event, "evtx")

    assert normalized["source_type"] == "windows_evtx"
    assert normalized["event_category"] == "authentication"
    assert normalized["outcome"] == "failure"
    assert normalized["username"] == "administrator"
    assert normalized["metadata"]["windows_event_code"] == "4625"


def test_normalize_multiple_events():
    events = [
        {
            "timestamp": "2026-11-15T10:15:01Z",
            "src_ip": "192.168.1.20",
            "dst_ip": "192.168.1.10",
            "protocol": "TCP",
        },
        {
            "timestamp": "2026-11-15T10:15:02Z",
            "src_ip": "192.168.1.30",
            "dst_ip": "192.168.1.10",
            "protocol": "UDP",
        },
    ]

    normalized = normalize_events(events, "pcap")

    assert len(normalized) == 2
    assert all(
        event["source_type"] == "pcap"
        for event in normalized
    )


def test_unsupported_source():
    with pytest.raises(ValueError):
        normalize_event({}, "unknown")

