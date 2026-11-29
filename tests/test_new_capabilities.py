import json
from pathlib import Path

import pytest

from pyhunter.detection.rule_config import load_rules
from pyhunter.detection.rules import detect_rdp_brute_force, detect_suspicious_dns, shannon_entropy
from pyhunter.ingestion.authlog_reader import read_authlog
from pyhunter.ingestion.evtx_reader import read_evtx
from pyhunter.intelligence.virustotal import IntelligenceCache, VirusTotalClient
from pyhunter.normalization.event_normalizer import normalize_events
from pyhunter.reporting.reports import render_csv_report, render_html_report, write_json_report
import pyhunter.intelligence.virustotal as vt_module
from pyhunter.pipeline import run_full_pipeline
from pyhunter.cli import build_parser
from pyhunter.intelligence.attack_mapper import map_alert_to_attack


def test_actual_evtx_reader_source_ip_survives_normalization():
    raw = None
    for sample in (Path("data/samples/Security.evtx"), Path("data/samples/SecurityAll.evtx")):
        if sample.is_file():
            raw = next((event for event in read_evtx(sample)
                        if event.get("src_ip") not in (None, "", "-")), None)
            if raw is not None:
                break
    assert raw is not None, "The bundled EVTX fixtures should include at least one source IP for integration coverage"
    normalized = normalize_events([raw], "evtx")[0]
    assert normalized["source_ip"] == raw["src_ip"]
    assert normalized["raw_event"] == raw


def test_authlog_explicit_year_and_timezone(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("Nov 15 10:15:01 host sshd[1]: Failed password for root from 198.51.100.4 port 123 ssh2\n", encoding="utf-8")
    event = read_authlog(path, year=2025, timezone_name="Europe/Berlin")[0]
    assert event["timestamp"].startswith("2025-11-15T10:15:01+01:00")
    normalized = normalize_events([event], "authlog")[0]
    assert normalized["timestamp"] == "2025-11-15T09:15:01Z"


def test_authlog_does_not_invent_missing_year(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("Nov 15 10:15:01 host sshd[1]: Failed password for root from 198.51.100.4 port 123 ssh2\n", encoding="utf-8")
    event = read_authlog(path)[0]
    assert event["timestamp"] is None
    assert event["syslog_timestamp"] == "Nov 15 10:15:01"


def test_rule_loader_and_duplicate_rejection(tmp_path):
    assert {rule.rule_id for rule in load_rules()} >= {"PYH-001", "PYH-004", "PYH-005"}
    config = tmp_path / "bad.yaml"
    config.write_text("rules:\n  - rule_id: X\n    title: one\n    enabled: true\n    data_source: pcap\n    detection_type: not_supported\n    threshold: 1\n    window_minutes: 1\n    severity: low\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported detection_type"):
        load_rules(config)
    duplicate = tmp_path / "duplicate.yaml"
    rule = "  - rule_id: X\n    title: one\n    enabled: true\n    data_source: pcap\n    detection_type: port_scan\n    threshold: 1\n    window_minutes: 1\n    severity: low\n"
    duplicate.write_text("rules:\n" + rule + rule, encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate rule_id"):
        load_rules(duplicate)


def test_rdp_requires_remote_interactive_logon_context():
    base = {"source_type": "windows_evtx", "outcome": "failure", "source_ip": "198.51.100.4", "timestamp": "2026-01-01T00:00:00Z"}
    events = [{**base, "event_id": str(i), "metadata": {"windows_event_code": "4625", "logon_type": typ}} for i, typ in enumerate(["2", "10", "10"])]
    assert detect_rdp_brute_force(events, threshold=2)
    assert not detect_rdp_brute_force(events[:1], threshold=1)


def test_dns_and_port_alert_ids_are_evidence_specific():
    from pyhunter.detection.rules import detect_port_scanning
    base = {"source_type": "pcap", "event_category": "network", "source_ip": "192.0.2.2", "timestamp": "2026-01-01T00:00:00Z"}
    events = [{**base, "event_id": str(port), "destination_port": port} for port in range(1, 9)]
    assert detect_port_scanning(events)[0]["alert_id"].startswith("PYH-002-")
    packets = [{**event, "protocol": "TCP", "metadata": {"tcp_flags": "A"}} for event in events]
    assert not detect_port_scanning(packets)


def test_dns_entropy_looks_at_labels_and_preserves_context():
    assert shannon_entropy("aaaaaaaa") == 0
    event = {"event_id": "dns-1", "source_type": "pcap", "source_ip": "192.0.2.8", "metadata": {"dns_query": "a1b2c3d4e5f6g7h8.example.test"}}
    alerts = detect_suspicious_dns([event], entropy_threshold=3.0, minimum_label_length=12)
    assert alerts[0]["metadata"]["dns_query"] == "a1b2c3d4e5f6g7h8.example.test"
    assert alerts[0]["metadata"]["event_ids"] == ["dns-1"]
    benign = {"event_id": "dns-2", "source_type": "pcap", "metadata": {"dns_query": "aaaaaaaaaaaaaa.example.test"}}
    assert detect_suspicious_dns([benign], entropy_threshold=3.0, minimum_label_length=12) == []
    assert map_alert_to_attack({"rule_id": "PYH-005"})["techniques"][0]["technique_id"] == "T1071.004"


class FakeResponse:
    status_code = 200
    def raise_for_status(self):
        return None
    def json(self):
        return {"data": {"attributes": {"last_analysis_stats": {"malicious": 2, "suspicious": 0, "harmless": 4}}}}


class FakeSession:
    def __init__(self):
        self.calls = []
    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return FakeResponse()


class SequenceSession:
    def __init__(self, statuses):
        self.statuses, self.calls = list(statuses), []
    def get(self, url, **kwargs):
        self.calls.append(url)
        status = self.statuses.pop(0)
        response = FakeResponse()
        response.status_code = status
        if status >= 400:
            response.raise_for_status = lambda: (_ for _ in ()).throw(vt_module.requests.HTTPError())
        return response


def test_virustotal_cache_and_offline_guarantee(tmp_path):
    session = FakeSession()
    client = VirusTotalClient("fake-key", IntelligenceCache(tmp_path / "cache.sqlite3"), session=session)
    assert client.lookup("ip", "8.8.8.8", "online")["status"] == "malicious"
    assert client.lookup("ip", "8.8.8.8", "online")["cache_status"] == "hit"
    assert len(session.calls) == 1
    offline = VirusTotalClient("fake-key", IntelligenceCache(tmp_path / "offline.sqlite3"), session=session)
    assert offline.lookup("ip", "8.8.4.4", "offline")["status"] == "unknown"
    assert len(session.calls) == 1
    assert offline.lookup("ip", "203.0.113.7", "online")["status"] == "unknown"
    assert len(session.calls) == 1


def test_persistent_cache_expiration(tmp_path, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(vt_module.time, "time", lambda: now[0])
    cache = IntelligenceCache(tmp_path / "ttl.sqlite3", ttl_seconds=10)
    cache.put("ip", "8.8.8.8", {"status": "benign"})
    now[0] += 11
    assert cache.get("ip", "8.8.8.8") is None


def test_virustotal_rate_limit_retry_and_auth_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(vt_module.time, "sleep", lambda _seconds: None)
    retry_session = SequenceSession([429, 200])
    client = VirusTotalClient("fake-key", IntelligenceCache(tmp_path / "retry.sqlite3"), retries=1, session=retry_session)
    assert client.lookup("ip", "8.8.8.8", "online")["status"] == "malicious"
    assert len(retry_session.calls) == 2
    auth = VirusTotalClient("fake-key", IntelligenceCache(tmp_path / "auth.sqlite3"), session=SequenceSession([401]))
    assert auth.lookup("ip", "8.8.8.8", "online")["status"] == "unavailable"


def test_report_json_and_html_escape_untrusted_content(tmp_path):
    results = {"events": [], "alerts": [{"rule_id": "X", "title": "<script>alert(1)</script>", "description": "<b>evidence</b>", "severity": "low"}], "summary": {}}
    path = tmp_path / "report.json"
    report = write_json_report(results, path)
    assert json.loads(path.read_text(encoding="utf-8"))["alerts"][0]["rule_id"] == "X"
    html = render_html_report(results)
    assert "&lt;script&gt;" in html and "<script>alert(1)</script>" not in html
    assert report["generated_at"]
    csv_text = render_csv_report({"alerts": [{"description": "=1+1"}]})
    assert "'=1+1" in csv_text


def test_full_pipeline_runs_offline_with_synthetic_authlog(tmp_path):
    session = FakeSession()
    client = VirusTotalClient("fake-key", IntelligenceCache(tmp_path / "pipeline-cache.sqlite3"), session=session)
    results = run_full_pipeline(authlog_path="data/samples/simulation_auth.log", authlog_year=2026,
                                authlog_timezone="UTC", ioc_feed_path="data/intelligence/iocs.json",
                                intelligence_mode="offline", vt_client=client)
    assert results["summary"]["total_events"] > 0
    assert all(alert["threat_intelligence"]["mode"] == "offline" for alert in results["alerts"])
    assert session.calls == []


def test_cli_parses_sources_and_modes():
    args = build_parser().parse_args(["--pcap", "sample.pcapng", "--authlog", "auth.log", "--year", "2026", "--timezone", "UTC", "--intelligence", "offline"])
    assert args.pcap == "sample.pcapng" and args.authlog == "auth.log"
    assert args.year == 2026 and args.timezone == "UTC" and args.intelligence == "offline"
