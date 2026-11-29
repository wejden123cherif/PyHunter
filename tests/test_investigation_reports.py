import csv
import hashlib
import io
import json

from pyhunter.reporting.reports import build_report, render_csv_report, render_html_report
from pyhunter.pipeline import run_full_pipeline
from pyhunter.normalization.event_normalizer import generate_event_id, normalize_event


def _event(event_id, source_type, timestamp, **values):
    return {"event_id": event_id, "source_type": source_type, "timestamp": timestamp,
            "source_ip": values.pop("source_ip", "198.51.100.20"), "outcome": values.pop("outcome", "failure"),
            "username": values.pop("username", "analyst"), "host": values.pop("host", "lab-host"),
            "metadata": values.pop("metadata", {}), "raw_event": values.pop("raw_event", {}), **values}


def test_report_resolves_event_ids_and_counts_unresolved_references():
    event = _event("evt-1", "linux_auth", "2026-01-01T00:00:00Z", evidence_ref="auth.log",
                   metadata={"raw_message": "Failed password for analyst from 198.51.100.20"})
    report = build_report({"events": [event], "alerts": [{"rule_id": "PYH-001", "related_event_ids": ["evt-1", "missing"]}]})
    alert = report["alerts"][0]
    assert alert["related_event_ids"] == ["evt-1", "missing"]
    assert alert["evidence_records"][0]["fields"]["Original log message"].startswith("Failed password")
    assert alert["unresolved_event_ids"] == ["missing"]
    assert report["summary"]["unresolved_evidence_references"] == 1


def test_report_formats_pcap_linux_and_evtx_fields_without_inventing_data():
    pcap = _event("p-1", "pcap", "2026-01-01T00:00:00Z", evidence_ref="scan.pcap", packet_number=7,
                  destination_ip="203.0.113.8", source_port=50000, destination_port=22, protocol="TCP",
                  metadata={"tcp_flags": "S", "dns_query": None}, raw_event={"source": "scan.pcap", "packet_number": 7})
    linux = _event("l-1", "linux_auth", None, evidence_ref="auth.log", source_ip="198.51.100.20",
                   metadata={"raw_message": "Failed password", "line_number": 19})
    evtx = _event("w-1", "windows_evtx", "2026-01-01T00:01:00Z", evidence_ref="Security.evtx",
                  metadata={"windows_event_code": "4625", "logon_type": "10"}, raw_event={"record_id": 420})
    report = build_report({"events": [pcap, linux, evtx], "alerts": [
        {"rule_id": "PYH-002", "related_event_ids": ["p-1"]},
        {"rule_id": "PYH-001", "related_event_ids": ["l-1"]},
        {"rule_id": "PYH-004", "related_event_ids": ["w-1"]},
    ]})
    pcap_fields = report["alerts"][0]["evidence_records"][0]["fields"]
    assert pcap_fields["Packet number"] == 7 and pcap_fields["Destination IP"] == "203.0.113.8"
    linux_fields = report["alerts"][1]["evidence_records"][0]["fields"]
    assert linux_fields["Line number"] == 19 and linux_fields["Timestamp"] == "Not available"
    evtx_fields = report["alerts"][2]["evidence_records"][0]["fields"]
    assert evtx_fields["Windows event code"] == "4625" and evtx_fields["Logon type"] == "10"
    assert evtx_fields["Original record reference"] == 420


def test_related_timeline_orders_aware_timestamps_and_separates_unknown_timezones():
    events = [_event("late", "pcap", "2026-01-01T02:00:00+02:00"),
              _event("early", "linux_auth", "2026-01-01T00:30:00Z"),
              _event("unknown", "windows_evtx", "2026-01-01T00:15:00")]
    report = build_report({"events": events, "alerts": [{"rule_id": "X", "related_event_ids": ["late", "early", "unknown"]}]})
    assert [row["event_id"] for row in report["timeline"]] == ["late", "early"]
    alert = report["alerts"][0]
    assert [row["event_id"] for row in alert["related_timeline"]] == ["late", "early"]
    assert alert["related_timeline_unordered"][0]["ordering_status"] == "timezone_unknown"


def test_detection_explanations_use_rule_metadata_and_resolved_events():
    pcap = _event("p1", "pcap", "2026-01-01T00:00:00Z", destination_ip="203.0.113.1", destination_port=22)
    pcap2 = _event("p2", "pcap", "2026-01-01T00:00:10Z", destination_ip="203.0.113.2", destination_port=80)
    auth = _event("a1", "linux_auth", "2026-01-01T00:00:00Z", username="root")
    auth2 = _event("a2", "linux_auth", "2026-01-01T00:00:10Z", username="admin")
    dns = _event("d1", "pcap", "2026-01-01T00:01:00Z", metadata={"dns_query": "a1b2c3d4e5f6g7h8.example"})
    report = build_report({"events": [pcap, pcap2, auth, auth2, dns], "alerts": [
        {"rule_id": "PYH-002", "source_ip": "198.51.100.20", "related_event_ids": ["p1", "p2"], "metadata": {"configured_threshold": 8, "configured_window_minutes": 2, "destination_ports": [22, 80]}},
        {"rule_id": "PYH-001", "source_ip": "198.51.100.20", "related_event_ids": ["a1", "a2"], "metadata": {"configured_threshold": 5, "configured_window_minutes": 3}},
        {"rule_id": "PYH-005", "related_event_ids": ["d1"], "metadata": {"dns_query": "a1b2c3d4e5f6g7h8.example", "dns_label": "a1b2c3d4e5f6g7h8", "shannon_entropy": 4.0, "configured_entropy_threshold": 3.5, "configured_minimum_label_length": 12}},
    ]})
    port = report["alerts"][0]["detection_explanation"]
    assert port["observed_distinct_port_count"] == 2 and port["threshold"] == 8 and len(port["affected_destinations"]) == 2
    auth_explanation = report["alerts"][1]["detection_explanation"]
    assert auth_explanation["affected_accounts"] == ["admin", "root"] and auth_explanation["window_minutes"] == 3
    dns_explanation = report["alerts"][2]["detection_explanation"]
    assert dns_explanation["entropy_threshold"] == 3.5 and dns_explanation["minimum_label_length"] == 12


def test_intelligence_view_distinguishes_offline_and_not_applicable():
    alert = {"rule_id": "X", "ioc_matches": [{"indicator": "bad.example", "type": "domain", "source": "lab-feed", "confidence": 80}],
             "threat_intelligence": {"mode": "offline", "virustotal": [
                 {"indicator": "bad.example", "type": "domain", "source": "virustotal", "status": "unknown", "cache_status": "miss", "reason": "Offline mode; no cached result"},
                 {"indicator": "192.168.1.1", "type": "ip", "source": "virustotal", "status": "unknown", "cache_status": "not_applicable", "reason": "Indicator is private, reserved, synthetic, or invalid"},
                 {"indicator": "8.8.8.8", "type": "ip", "source": "virustotal", "status": "unavailable", "cache_status": "miss", "reason": "Rate limited"},
             ]}}
    view = build_report({"events": [], "alerts": [alert]})["alerts"][0]["intelligence_view"]
    assert [row["lookup_status"] for row in view["virustotal"]] == ["offline", "not_applicable", "unavailable"]
    assert view["local_ioc_matches"][0]["confidence"] == 80


def test_html_is_escaped_and_report_shapes_remain_compatible():
    malicious = "<script>alert(1)</script>"
    event = _event("evt-1", "linux_auth", "2026-01-01T00:00:00Z", evidence_ref="auth.log",
                   metadata={"raw_message": malicious})
    results = {"events": [event], "alerts": [{"alert_id": "a1", "rule_id": "PYH-001", "title": malicious,
        "severity": "high", "event_count": 1, "related_event_ids": ["evt-1"], "description": malicious}],
        "summary": {"total_alerts": 1}, "analysis": {"intelligence_mode": "offline"}}
    report = build_report(results)
    assert {"events", "alerts", "summary", "analysis", "timeline", "limitations"} <= report.keys()
    assert report["alerts"][0]["related_event_ids"] == ["evt-1"]
    html = render_html_report(results)
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)</script>" not in html
    fields = next(csv.reader(io.StringIO(render_csv_report(results))))
    assert fields == ["alert_id", "rule_id", "title", "severity", "source_ip", "event_count", "first_seen", "last_seen", "description"]
    assert "'&lt;script" not in html  # HTML escaping does not alter CSV format.


def test_pipeline_attaches_evidence_reference_and_sha256(tmp_path):
    class OfflineClient:
        def lookup(self, kind, indicator, mode):
            return {"status": "unknown", "source": "virustotal", "cache_status": "miss", "reason": "Offline mode"}

    path = tmp_path / "case-auth.log"
    path.write_text("Nov 15 10:15:01 host sshd[1]: Failed password for root from 198.51.100.9 port 22 ssh2\n", encoding="utf-8")
    results = run_full_pipeline(authlog_path=str(path), authlog_year=2026, authlog_timezone="UTC",
                                ioc_feed_path="data/intelligence/iocs.json", intelligence_mode="offline",
                                evidence_names={"authlog": "case-auth.log"}, vt_client=OfflineClient())
    assert results["events"][0]["evidence_ref"] == "case-auth.log"
    provenance = results["analysis"]["evidence_files"][0]
    assert provenance["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert provenance["hash_status"] == "computed"


def test_optional_packet_and_evtx_references_do_not_change_event_ids():
    pcap = {"timestamp": "2026-01-01T00:00:00Z", "src_ip": "198.51.100.1", "dst_ip": "203.0.113.2",
            "src_port": 12345, "dst_port": 443, "protocol": "TCP"}
    assert normalize_event({**pcap, "packet_number": 4}, "pcap")["event_id"] == generate_event_id("pcap", pcap)
    evtx = {"timestamp": "2026-01-01T00:00:00Z", "event_id": 4625, "src_ip": "198.51.100.1",
            "username": "analyst", "logon_type": "10"}
    assert normalize_event({**evtx, "record_id": 77}, "evtx")["event_id"] == generate_event_id("windows_evtx", evtx)
