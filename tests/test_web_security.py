import json

import app as web_app


def test_registration_requires_csrf_and_report_owner(tmp_path, monkeypatch):
    monkeypatch.setattr(web_app, "DATABASE", tmp_path / "users.sqlite3")
    monkeypatch.setattr(web_app, "REPORTS", tmp_path / "reports")
    web_app.app.config.update(TESTING=True)
    client = web_app.app.test_client()
    client.get("/register")
    with client.session_transaction() as session:
        token = session["csrf_token"]
    rejected = client.post("/register", data={"username": "analyst", "password": "long-password"})
    assert rejected.status_code == 400
    accepted = client.post("/register", data={"username": "analyst", "password": "long-password", "csrf_token": token})
    assert accepted.status_code == 302
    with client.session_transaction() as session:
        session["user_id"] = 2
    web_app.REPORTS.mkdir()
    (web_app.REPORTS / "web_abc123.json").write_text(json.dumps({"_owner_user_id": 1, "events": [], "alerts": []}), encoding="utf-8")
    assert client.get("/report/abc123/json").status_code == 404


def test_dashboard_renders_resolved_evidence_details(tmp_path, monkeypatch):
    monkeypatch.setattr(web_app, "REPORTS", tmp_path / "reports")
    web_app.REPORTS.mkdir()
    (web_app.REPORTS / "web_report123.json").write_text(json.dumps({
        "_owner_user_id": 5,
        "events": [{"event_id": "evt-1", "source_type": "pcap", "timestamp": "2026-01-01T00:00:00Z",
                    "evidence_ref": "lab.pcap", "source_ip": "198.51.100.20", "destination_ip": "203.0.113.8",
                    "source_port": 50000, "destination_port": 22, "protocol": "TCP", "packet_number": 3,
                    "outcome": "unknown", "metadata": {"tcp_flags": "S"}, "raw_event": {"packet_number": 3}}],
        "alerts": [{"alert_id": "PYH-002-abc", "rule_id": "PYH-002", "title": "Port scan",
                    "severity": "medium", "source_ip": "198.51.100.20", "event_count": 1,
                    "related_event_ids": ["evt-1"], "metadata": {"configured_threshold": 8,
                    "configured_window_minutes": 1, "destination_ports": [22]}}],
        "analysis": {"intelligence_mode": "offline"}, "summary": {},
    }), encoding="utf-8")
    web_app.app.config.update(TESTING=True)
    client = web_app.app.test_client()
    with client.session_transaction() as session:
        session["user_id"] = 5
        session["username"] = "analyst"
    response = client.get("/dashboard?report=report123")
    assert response.status_code == 200
    page = response.get_data(as_text=True)
    assert "Investigation detail" in page
    assert "Destination IP" in page and "203.0.113.8" in page
    assert "configured threshold" in page or "Configured Threshold" in page
