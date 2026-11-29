import logging
import hashlib
from pathlib import Path

from pyhunter.ingestion.pcap_reader import read_pcap
from pyhunter.ingestion.authlog_reader import read_authlog
from pyhunter.ingestion.evtx_reader import read_evtx

from pyhunter.normalization.event_normalizer import normalize_events
from pyhunter.detection.engine import run_detection_engine

from pyhunter.intelligence.feed_loader import load_ioc_feed
from pyhunter.intelligence.enricher import enrich_alerts
from pyhunter.intelligence.context_engine import enrich_threat_context
from pyhunter.intelligence.virustotal import VirusTotalClient

LOGGER = logging.getLogger(__name__)


def run_ingestion_pipeline(
    pcap_path=None,
    authlog_path=None,
    evtx_path=None,
    authlog_year=None,
    authlog_timezone=None,
    evidence_names=None,
):
    """Ingest and normalize available security events."""

    normalized_events = []

    evidence_names = evidence_names or {}

    if pcap_path:
        LOGGER.info("Reading PCAP")
        events = read_pcap(pcap_path)
        normalized_events.extend(normalize_events(events, "pcap"))
        for event in normalized_events:
            if event.get("source_type") == "pcap":
                event["evidence_ref"] = evidence_names.get("pcap") or Path(pcap_path).name

    if authlog_path:
        LOGGER.info("Reading Linux authentication logs")
        events = read_authlog(authlog_path, year=authlog_year, timezone_name=authlog_timezone)
        normalized_events.extend(normalize_events(events, "authlog"))
        for event in normalized_events:
            if event.get("source_type") == "linux_auth":
                event["evidence_ref"] = evidence_names.get("authlog") or Path(authlog_path).name

    if evtx_path:
        LOGGER.info("Reading Windows EVTX")
        events = read_evtx(evtx_path)
        normalized_events.extend(normalize_events(events, "evtx"))
        for event in normalized_events:
            if event.get("source_type") == "windows_evtx":
                event["evidence_ref"] = evidence_names.get("evtx") or Path(evtx_path).name

    LOGGER.info("Normalized events: %s", len(normalized_events))

    return normalized_events


def run_full_pipeline(
    pcap_path=None,
    authlog_path=None,
    evtx_path=None,
    ioc_feed_path="data/intelligence/iocs.json",
    rules_path=None,
    intelligence_mode="offline",
    authlog_year=None,
    authlog_timezone=None,
    vt_client=None,
    evidence_names=None,
):
    """Run ingestion, normalization, detection, and advanced threat enrichment."""

    # Phase 1: Ingestion and normalization
    events = run_ingestion_pipeline(
        pcap_path=pcap_path,
        authlog_path=authlog_path,
        evtx_path=evtx_path,
        authlog_year=authlog_year,
        authlog_timezone=authlog_timezone,
        evidence_names=evidence_names,
    )

    # Phase 2: Detection
    LOGGER.info("Starting detection engine")
    alerts = run_detection_engine(events, rules_path=rules_path)

    # Phase 3: Threat intelligence loading
    LOGGER.info("Loading local threat intelligence")
    feed = load_ioc_feed(ioc_feed_path)

    # Phase 4: IOC enrichment
    LOGGER.info("Enriching alerts with local IOC information")
    enriched_alerts = enrich_alerts(
        alerts,
        events,
        feed["indicators"],
    )

    # Phase 5: Advanced threat context enrichment
    LOGGER.info("Building threat context")
    final_alerts = enrich_threat_context(
        enriched_alerts,
        events,
    )

    vt = vt_client or VirusTotalClient()
    for alert in final_alerts:
        indicators = set()
        if alert.get("source_ip"):
            indicators.add(("ip", alert["source_ip"]))
        related = set(alert.get("related_event_ids", []))
        for event in events:
            if event.get("event_id") in related:
                domain = event.get("metadata", {}).get("dns_query")
                if domain:
                    indicators.add(("domain", domain))
        alert["threat_intelligence"]["virustotal"] = [
            {"type": kind, "indicator": value, **vt.lookup(kind, value, intelligence_mode)}
            for kind, value in sorted(indicators)
        ]
        alert["threat_intelligence"]["mode"] = intelligence_mode

    # Phase 6: Pipeline statistics
    enriched_count = sum(
        1 for alert in final_alerts
        if alert["threat_intelligence"]["enriched"]
    )

    critical_count = sum(
        1 for alert in final_alerts
        if alert["risk_assessment"]["level"] == "critical"
    )

    correlated_count = sum(
        1 for alert in final_alerts
        if alert["correlation"]["correlated"]
    )

    # Phase 7: Return final results
    evidence_files = []
    for source_type, path in (("pcap", pcap_path), ("linux_auth", authlog_path), ("windows_evtx", evtx_path)):
        if not path:
            continue
        reference = (evidence_names or {}).get({"pcap": "pcap", "linux_auth": "authlog", "windows_evtx": "evtx"}[source_type]) or Path(path).name
        try:
            digest = hashlib.sha256()
            with open(path, "rb") as evidence_file:
                for chunk in iter(lambda: evidence_file.read(1024 * 1024), b""):
                    digest.update(chunk)
            evidence_files.append({"source_type": source_type, "evidence_ref": reference, "size_bytes": Path(path).stat().st_size,
                                   "sha256": digest.hexdigest(), "hash_status": "computed"})
        except OSError as error:
            evidence_files.append({"source_type": source_type, "evidence_ref": reference, "size_bytes": None,
                                   "sha256": None, "hash_status": "unavailable", "reason": type(error).__name__})

    return {
        "events": events,
        "alerts": final_alerts,
        "analysis": {
            "authlog_year": authlog_year,
            "authlog_timezone": authlog_timezone or "unknown",
            "intelligence_mode": intelligence_mode,
            "rules_file": str(rules_path or "pyhunter/rules/rules.yaml"),
            "evidence_files": evidence_files,
        },
        "summary": {
            "total_events": len(events),
            "total_alerts": len(final_alerts),
            "enriched_alerts": enriched_count,
            "ioc_count": len(feed["indicators"]),
            "critical_risk_alerts": critical_count,
            "correlated_alerts": correlated_count,
            "intelligence_mode": intelligence_mode,
        },
    }
