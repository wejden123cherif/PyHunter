
import hashlib
import ipaddress
import json
from datetime import datetime, timezone
from typing import Any


def first_value(event: dict, *keys: str) -> Any:
    """Return the first available, non-empty value from possible field names."""
    for key in keys:
        value = event.get(key)
        if value not in (None, ""):
            return value
    return None


def normalize_ip(value: Any) -> str | None:
    """Validate and standardize an IP address."""
    if value in (None, "", "-", "0.0.0.0", "::"):
        return None

    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def normalize_timestamp(value: Any) -> tuple[str | None, str]:
    """
    Convert a timestamp into ISO 8601 UTC when its timezone is known.

    Timezone-naive timestamps remain timezone-naive and are marked unknown.
    """
    if value in (None, ""):
        return None, "unknown"

    try:
        if isinstance(value, (int, float)):
            dt = datetime.fromtimestamp(value, tz=timezone.utc)

        elif isinstance(value, datetime):
            dt = value

        else:
            text = str(value).strip()

            if text.endswith("Z"):
                text = text[:-1] + "+00:00"

            dt = datetime.fromisoformat(text)

        if dt.tzinfo is None:
            return dt.isoformat(), "unknown"

        return (
            dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
            "UTC",
        )

    except (ValueError, TypeError, OverflowError, OSError):
        return None, "unknown"


def generate_event_id(source_type: str, raw_event: dict) -> str:
    """Generate a deterministic identifier from the source and event data."""
    serialized = json.dumps(
        {"source_type": source_type, "event": raw_event},
        sort_keys=True,
        default=str,
    )
    digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    return digest[:16]


def normalize_pcap_event(event: dict) -> dict:
    """Convert a PCAP reader event into the common schema."""

    timestamp, timestamp_timezone = normalize_timestamp(
        first_value(event, "timestamp", "time")
    )
    protocol = first_value(event, "protocol", "transport_protocol")
    protocol = str(protocol).upper() if protocol else None

    # Packet numbers are display provenance; exclude them from the historical
    # event-ID input so adding traceability does not change existing IDs.
    identity_event = {key: value for key, value in event.items() if key != "packet_number"}
    normalized = {
        "event_id": generate_event_id("pcap", identity_event),
        "timestamp": timestamp,
        "timestamp_timezone": timestamp_timezone,
        "source_type": "pcap",
        "event_category": "network",
        "event_type": "network_connection",
        "packet_number": first_value(event, "packet_number"),
        "evidence_ref": first_value(event, "evidence_ref"),
        "source_ip": normalize_ip(
            first_value(event, "src_ip", "source_ip", "src")
        ),
        "destination_ip": normalize_ip(
            first_value(event, "dst_ip", "destination_ip", "dst")
        ),
        "source_port": first_value(event, "src_port", "source_port"),
        "destination_port": first_value(
            event, "dst_port", "destination_port"
        ),
        "username": None,
        "protocol": protocol,
        "action": "network_communication",
        "outcome": "unknown",
        "host": None,
        "raw_event": event,
        "metadata": {
            "tcp_flags": first_value(event, "tcp_flags", "flags"),
            "dns_query": first_value(event, "dns_query", "query"),
        },
    }

    return normalized


def normalize_authlog_event(event: dict) -> dict:
    """Convert a Linux authentication log event into the common schema."""

    timestamp, timestamp_timezone = normalize_timestamp(
        first_value(event, "timestamp", "time")
    )
    declared_timezone = event.get("timestamp_timezone")
    if timestamp_timezone == "unknown" and declared_timezone not in (None, "", "unknown") and timestamp:
        try:
            from zoneinfo import ZoneInfo
            parsed = datetime.fromisoformat(timestamp).replace(tzinfo=ZoneInfo(str(declared_timezone)))
            timestamp, timestamp_timezone = normalize_timestamp(parsed)
        except (ValueError, KeyError):
            pass

    result = str(
        first_value(event, "result", "event_type", "status") or ""
    ).lower()

    if "success" in result or "accepted" in result:
        outcome = "success"
    elif "failure" in result or "failed" in result or "invalid" in result:
        outcome = "failure"
    else:
        outcome = "unknown"

    normalized = {
        "event_id": generate_event_id("linux_auth", event),
        "timestamp": timestamp,
        "timestamp_timezone": timestamp_timezone,
        "source_type": "linux_auth",
        "event_category": "authentication",
        "event_type": "ssh_authentication",
        "evidence_ref": first_value(event, "evidence_ref"),
        "source_ip": normalize_ip(
            first_value(event, "source_ip", "src_ip", "ip")
        ),
        "destination_ip": None,
        "source_port": first_value(event, "port", "source_port", "src_port"),
        "destination_port": None,
        "username": first_value(event, "username", "user"),
        "protocol": "SSH",
        "action": "login",
        "outcome": outcome,
        "host": first_value(event, "hostname", "host"),
        "raw_event": event,
        "metadata": {
            "process": first_value(event, "process"),
            "line_number": first_value(event, "line_number"),
            "raw_message": first_value(event, "raw_message", "message"),
        },
    }

    return normalized


def normalize_evtx_event(event: dict) -> dict:
    """Convert a Windows EVTX security event into the common schema."""

    timestamp, timestamp_timezone = normalize_timestamp(
        first_value(event, "timestamp", "system_time", "time")
    )

    event_code = first_value(event, "event_id", "event_code")
    event_code = str(event_code) if event_code is not None else None

    username = first_value(
        event, "username", "target_username", "TargetUserName"
    )

    # EVTX record numbers are traceability metadata; keep the established ID
    # stable when this optional reference is available.
    identity_event = {key: value for key, value in event.items() if key != "record_id"}
    normalized = {
        "event_id": generate_event_id("windows_evtx", identity_event),
        "timestamp": timestamp,
        "timestamp_timezone": timestamp_timezone,
        "source_type": "windows_evtx",
        "event_category": "authentication",
        "event_type": "windows_logon_failure",
        "evidence_ref": first_value(event, "evidence_ref"),
        "source_ip": normalize_ip(
            first_value(event, "ip_address", "source_ip", "src_ip", "ip")
        ),
        "destination_ip": None,
        "source_port": None,
        "destination_port": None,
        "username": username,
        "protocol": None,
        "action": "login",
        "outcome": "failure",
        "host": first_value(event, "computer", "hostname", "host"),
        "raw_event": event,
        "metadata": {
            "windows_event_code": event_code,
            "logon_type": first_value(event, "logon_type"),
            "status": first_value(event, "status"),
            "sub_status": first_value(event, "sub_status"),
            "authentication_package": first_value(
                event, "authentication_package"
            ),
            "process_name": first_value(event, "process_name"),
            "target_domain": first_value(event, "target_domain"),
        },
    }

    return normalized


def normalize_event(event: dict, source_type: str) -> dict:
    """Dispatch an event to the correct source-specific normalizer."""

    normalizers = {
        "pcap": normalize_pcap_event,
        "authlog": normalize_authlog_event,
        "linux_auth": normalize_authlog_event,
        "evtx": normalize_evtx_event,
        "windows_evtx": normalize_evtx_event,
    }

    normalizer = normalizers.get(source_type.lower())

    if normalizer is None:
        raise ValueError(f"Unsupported event source: {source_type}")

    return normalizer(event)


def normalize_events(events: list[dict], source_type: str) -> list[dict]:
    """Normalize a collection of events from one source."""

    return [
        normalize_event(event, source_type)
        for event in events
    ]

