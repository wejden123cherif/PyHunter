
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
from math import log2


def parse_timestamp(value):
    """Parse an ISO timestamp without inventing a missing timezone."""
    if not value:
        return None

    try:
        text = str(value)
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"

        return datetime.fromisoformat(text)
    except (ValueError, TypeError):
        return None


def make_alert(
    rule_id,
    title,
    description,
    severity,
    source_ip,
    events,
):
    """Create a consistent alert structure."""

    evidence_key = "|".join(sorted(str(event.get("event_id", "")) for event in events))
    alert_key = hashlib.sha256(evidence_key.encode("utf-8")).hexdigest()[:12]
    return {
        "alert_id": f"{rule_id}-{alert_key}",
        "rule_id": rule_id,
        "title": title,
        "description": description,
        "severity": severity,
        "source_ip": source_ip,
        "event_count": len(events),
        "first_seen": min(
            (e["timestamp"] for e in events if e.get("timestamp")),
            default=None,
        ),
        "last_seen": max(
            (e["timestamp"] for e in events if e.get("timestamp")),
            default=None,
        ),
        "related_event_ids": [
            e["event_id"] for e in events
        ],
        "status": "new",
        "metadata": {},
    }


def detect_ssh_brute_force(
    events,
    threshold=5,
    window_minutes=5,
):
    """
    Detect repeated failed SSH authentication attempts.

    Events with unknown timestamps are excluded from the
    time-window calculation rather than assigned an invented time.
    """

    grouped = defaultdict(list)

    for event in events:
        if event.get("event_category") != "authentication":
            continue

        if event.get("source_type") != "linux_auth":
            continue

        if event.get("outcome") != "failure":
            continue

        source_ip = event.get("source_ip")
        timestamp = parse_timestamp(event.get("timestamp"))

        if source_ip and timestamp:
            grouped[(source_ip, timestamp.utcoffset() is not None)].append((timestamp, event))

    alerts = []

    for (source_ip, _aware), records in grouped.items():
        records.sort(key=lambda item: item[0])

        for index, (start_time, _) in enumerate(records):
            window_events = []

            for timestamp, event in records[index:]:
                # Avoid comparing aware and naive timestamps.
                if (timestamp.tzinfo is None) != (
                    start_time.tzinfo is None
                ):
                    continue

                if timestamp - start_time > timedelta(
                    minutes=window_minutes
                ):
                    break

                window_events.append(event)

            if len(window_events) >= threshold:
                alert = make_alert(
                    rule_id="PYH-001",
                    title="Possible SSH brute-force activity",
                    description=(
                        f"{len(window_events)} failed SSH "
                        f"authentication attempts from {source_ip} "
                        f"within {window_minutes} minutes."
                    ),
                    severity="high",
                    source_ip=source_ip,
                    events=window_events,
                )
                alerts.append(alert)
                break

    return alerts


def detect_port_scanning(
    events,
    threshold=8,
    window_minutes=1,
):
    """
    Detect connections to many distinct destination ports
    from the same source IP within a short time window.
    """

    grouped = defaultdict(list)

    for event in events:
        if event.get("event_category") != "network":
            continue

        source_ip = event.get("source_ip")
        destination_port = event.get("destination_port")
        timestamp = parse_timestamp(event.get("timestamp"))

        if str(event.get("protocol", "")).upper() == "TCP":
            flags = event.get("metadata", {}).get("tcp_flags")
            if flags is not None and ("S" not in str(flags) or "A" in str(flags)):
                continue

        if source_ip and destination_port is not None and timestamp:
            grouped[(source_ip, timestamp.utcoffset() is not None)].append((timestamp, event))

    alerts = []

    for (source_ip, _aware), records in grouped.items():
        records.sort(key=lambda item: item[0])

        for index, (start_time, _) in enumerate(records):
            window_events = []

            for timestamp, event in records[index:]:
                if (timestamp.tzinfo is None) != (
                    start_time.tzinfo is None
                ):
                    continue

                if timestamp - start_time > timedelta(
                    minutes=window_minutes
                ):
                    break

                window_events.append(event)

            ports = {
                event.get("destination_port")
                for event in window_events
                if event.get("destination_port") is not None
            }

            if len(ports) >= threshold:
                alert = make_alert(
                    rule_id="PYH-002",
                    title="Possible port scanning activity",
                    description=(
                        f"Source {source_ip} contacted "
                        f"{len(ports)} distinct destination ports "
                        f"within {window_minutes} minute(s)."
                    ),
                    severity="medium",
                    source_ip=source_ip,
                    events=window_events,
                )
                alert["metadata"]["destination_ports"] = sorted(
                    ports, key=lambda value: str(value)
                )
                alerts.append(alert)
                break

    return alerts


def detect_windows_auth_failures(
    events,
    threshold=5,
    window_minutes=5,
):
    """Detect repeated Windows Event ID 4625 failures."""

    grouped = defaultdict(list)

    for event in events:
        if event.get("source_type") != "windows_evtx":
            continue

        if event.get("outcome") != "failure":
            continue

        source_ip = event.get("source_ip")
        timestamp = parse_timestamp(event.get("timestamp"))

        if source_ip and timestamp:
            grouped[(source_ip, timestamp.utcoffset() is not None)].append((timestamp, event))

    alerts = []

    for (source_ip, _aware), records in grouped.items():
        records.sort(key=lambda item: item[0])

        for index, (start_time, _) in enumerate(records):
            window_events = []

            for timestamp, event in records[index:]:
                if (timestamp.tzinfo is None) != (
                    start_time.tzinfo is None
                ):
                    continue

                if timestamp - start_time > timedelta(
                    minutes=window_minutes
                ):
                    break

                window_events.append(event)

            if len(window_events) >= threshold:
                alerts.append(
                    make_alert(
                        rule_id="PYH-003",
                        title="Repeated Windows logon failures",
                        description=(
                            f"{len(window_events)} failed Windows "
                            f"logons from {source_ip} within "
                            f"{window_minutes} minutes."
                        ),
                        severity="medium",
                        source_ip=source_ip,
                        events=window_events,
                    )
                )
                break

    return alerts


def detect_rdp_brute_force(events, threshold=5, window_minutes=5):
    """Detect 4625 failures with LogonType 10 (RemoteInteractive/RDP)."""
    rdp_events = [event for event in events
                  if str(event.get("metadata", {}).get("windows_event_code")) == "4625"
                  and str(event.get("metadata", {}).get("logon_type", "")).strip() == "10"]
    alerts = detect_windows_auth_failures(rdp_events, threshold, window_minutes)
    for alert in alerts:
        alert.update(rule_id="PYH-004", title="Possible RDP authentication brute force",
                     severity="high", description=f"Repeated Event ID 4625 failures with RemoteInteractive logon type 10 from {alert['source_ip']}.")
    return alerts


def shannon_entropy(value):
    """Return Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = defaultdict(int)
    for char in value:
        counts[char] += 1
    length = len(value)
    return -sum((count / length) * log2(count / length) for count in counts.values())


def detect_suspicious_dns(events, entropy_threshold=3.5, minimum_label_length=12):
    """Flag long DNS labels with elevated entropy, as a triage signal only."""
    alerts = []
    for event in events:
        if event.get("source_type") != "pcap":
            continue
        metadata = event.get("metadata", {})
        domain = metadata.get("dns_query") or event.get("dns_query")
        if not domain:
            continue
        labels = [label for label in str(domain).rstrip(".").lower().split(".") if label]
        candidates = [(label, shannon_entropy(label)) for label in labels if len(label) >= minimum_label_length]
        if not candidates:
            continue
        label, entropy = max(candidates, key=lambda pair: pair[1])
        if entropy < entropy_threshold:
            continue
        alert = make_alert("PYH-005", "High-entropy DNS label",
                           f"DNS label {label!r} in {domain} has Shannon entropy {entropy:.2f} bits/character; this is a heuristic, not proof of tunneling or C2.",
                           "medium", event.get("source_ip"), [event])
        alert["metadata"].update(dns_query=domain, dns_label=label, shannon_entropy=round(entropy, 4),
                                 interpretation="heuristic_only", event_ids=[event.get("event_id")])
        alerts.append(alert)
    return alerts

