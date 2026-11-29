"""SOC-oriented JSON, HTML, and CSV report generation."""
import csv
import html
import io
import json
from datetime import datetime, timezone
from pathlib import Path


UNAVAILABLE = "Not available"


def _iso_datetime(value):
    if value in (None, ""):
        return None
    try:
        text = str(value).strip()
        return datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
    except (TypeError, ValueError):
        return None


def _display(value):
    return UNAVAILABLE if value in (None, "") else value


def _evidence_record(event):
    source = event.get("source_type")
    raw = event.get("raw_event") if isinstance(event.get("raw_event"), dict) else {}
    metadata = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}
    common = {
        "event_id": _display(event.get("event_id")),
        "timestamp": _display(event.get("timestamp")),
        "evidence_ref": _display(event.get("evidence_ref") or raw.get("source")),
        "outcome": _display(event.get("outcome")),
        "source_ip": _display(event.get("source_ip")),
        "username": _display(event.get("username")),
        "hostname": _display(event.get("host") or raw.get("hostname") or raw.get("computer")),
        "normalized_data": event,
        "original_data": raw or UNAVAILABLE,
    }
    if source == "pcap":
        common.update(kind="PCAP", fields={
            "Event ID": common["event_id"], "Timestamp": common["timestamp"],
            "Source IP": common["source_ip"], "Destination IP": _display(event.get("destination_ip")),
            "Source port": _display(event.get("source_port")), "Destination port": _display(event.get("destination_port")),
            "Protocol": _display(event.get("protocol")), "TCP flags": _display(metadata.get("tcp_flags")),
            "DNS query": _display(metadata.get("dns_query")), "Evidence file": common["evidence_ref"],
            "Packet number": _display(event.get("packet_number") or raw.get("packet_number")),
        })
    elif source == "linux_auth":
        common.update(kind="Linux authentication", fields={
            "Event ID": common["event_id"], "Timestamp": common["timestamp"], "Source IP": common["source_ip"],
            "Username": common["username"], "Hostname": common["hostname"], "Outcome": common["outcome"],
            "Original log message": _display(metadata.get("raw_message") or raw.get("raw_message")),
            "Line number": _display(metadata.get("line_number") or raw.get("line_number")),
            "Evidence file": common["evidence_ref"],
        })
    elif source == "windows_evtx":
        common.update(kind="Windows EVTX", fields={
            "Event ID": common["event_id"], "Timestamp": common["timestamp"],
            "Windows event code": _display(metadata.get("windows_event_code") or raw.get("event_id")),
            "Source IP": common["source_ip"], "Username": common["username"], "Hostname": common["hostname"],
            "Logon type": _display(metadata.get("logon_type") or raw.get("logon_type")),
            "Outcome": common["outcome"], "Original record reference": _display(raw.get("record_id")),
            "Evidence file": common["evidence_ref"],
        })
    else:
        common.update(kind=_display(source), fields={
            "Event ID": common["event_id"], "Timestamp": common["timestamp"],
            "Source IP": common["source_ip"], "Outcome": common["outcome"],
            "Evidence file": common["evidence_ref"],
        })
    return common


def _timeline_for(events):
    ordered, unordered = [], []
    for event in events:
        value = event.get("timestamp")
        parsed = _iso_datetime(value)
        row = {"timestamp": value, "event_id": event.get("event_id"),
               "source_type": event.get("source_type"), "event_type": event.get("event_type"),
               "evidence_ref": event.get("evidence_ref")}
        if parsed is None:
            row["ordering_status"] = "missing_or_invalid_timestamp"
            unordered.append(row)
        elif parsed.utcoffset() is None:
            row["ordering_status"] = "timezone_unknown"
            unordered.append(row)
        else:
            row["_sort_time"] = parsed.astimezone(timezone.utc)
            row["original_timestamp"] = value
            row["timestamp"] = row["_sort_time"].isoformat().replace("+00:00", "Z")
            ordered.append(row)
    ordered.sort(key=lambda row: row["_sort_time"])
    for row in ordered:
        row.pop("_sort_time", None)
        row["ordering_status"] = "ordered_utc"
    return ordered, unordered


def _explain_detection(alert, evidence):
    metadata = alert.get("metadata") if isinstance(alert.get("metadata"), dict) else {}
    rule_id = alert.get("rule_id")
    detection_type = metadata.get("detection_type")
    explanation = {"rule_id": rule_id, "threshold": metadata.get("configured_threshold"),
                   "window_minutes": metadata.get("configured_window_minutes"),
                   "source_ip": _display(alert.get("source_ip"))}
    if detection_type == "port_scan" or rule_id == "PYH-002" or metadata.get("destination_ports") is not None:
        ports = metadata.get("destination_ports")
        if not isinstance(ports, list):
            ports = sorted({record["normalized_data"].get("destination_port") for record in evidence
                            if record["normalized_data"].get("destination_port") is not None}, key=str)
        destinations = sorted({record["normalized_data"].get("destination_ip") for record in evidence
                               if record["normalized_data"].get("destination_ip")})
        explanation.update(kind="port_scan", observed_distinct_port_count=len(set(ports)),
                           destination_ports=ports, affected_destinations=destinations)
        explanation["summary"] = (
            f"Observed {len(set(ports))} distinct destination ports from {_display(alert.get('source_ip'))}; "
            f"configured threshold: {_display(metadata.get('configured_threshold'))}; "
            f"window: {_display(metadata.get('configured_window_minutes'))} minute(s)."
        )
    elif detection_type == "dns_entropy" or rule_id == "PYH-005" or metadata.get("dns_label") is not None:
        explanation.update(kind="dns_entropy", domain=metadata.get("dns_query", UNAVAILABLE),
                           analyzed_label=metadata.get("dns_label", UNAVAILABLE),
                           shannon_entropy=metadata.get("shannon_entropy"),
                           entropy_threshold=metadata.get("configured_entropy_threshold"),
                           minimum_label_length=metadata.get("configured_minimum_label_length"))
        explanation["summary"] = (
            f"DNS label {_display(metadata.get('dns_label'))} measured {_display(metadata.get('shannon_entropy'))} "
            f"bits/character; configured entropy threshold: {_display(metadata.get('configured_entropy_threshold'))}; "
            f"minimum label length: {_display(metadata.get('configured_minimum_label_length'))}."
        )
    elif detection_type in {"ssh_brute_force", "windows_auth_failure", "rdp_brute_force"} or rule_id in {"PYH-001", "PYH-003", "PYH-004"}:
        failures = [record for record in evidence if record["normalized_data"].get("outcome") == "failure"]
        accounts = sorted({str(record["normalized_data"].get("username")) for record in failures
                           if record["normalized_data"].get("username")})
        explanation.update(kind="authentication", observed_failures=len(failures) or alert.get("event_count", 0),
                           affected_accounts=accounts)
        explanation["summary"] = (
            f"Observed {_display(explanation['observed_failures'])} failed authentication event(s) from "
            f"{_display(alert.get('source_ip'))}; configured threshold: {_display(metadata.get('configured_threshold'))}; "
            f"window: {_display(metadata.get('configured_window_minutes'))} minute(s)."
        )
    else:
        explanation.update(kind="other", observed_event_count=alert.get("event_count", len(evidence)))
        explanation["summary"] = "The rule matched the evidence listed below; its detector-specific explanation is unavailable."
    return explanation


def _intelligence_view(alert, default_mode="offline"):
    intelligence = alert.get("threat_intelligence") if isinstance(alert.get("threat_intelligence"), dict) else {}
    mode = intelligence.get("mode", default_mode)
    vt_rows = []
    for item in intelligence.get("virustotal", []) or []:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status", "unknown")).lower()
        reason = item.get("reason")
        if status == "unknown" and reason and any(word in str(reason).lower() for word in ("private", "reserved", "synthetic", "invalid")):
            presentation = "not_applicable"
        elif status == "unknown" and mode == "offline" and item.get("cache_status") != "hit":
            presentation = "offline"
        else:
            presentation = status
        vt_rows.append({"indicator": item.get("indicator", UNAVAILABLE), "type": item.get("type", UNAVAILABLE),
                        "provider": item.get("source", "VirusTotal"), "reputation": status,
                        "lookup_status": presentation, "cache_status": item.get("cache_status", UNAVAILABLE),
                        "retrieved_at": item.get("retrieved_at", UNAVAILABLE), "reason": reason or UNAVAILABLE,
                        "confidence": item.get("confidence", UNAVAILABLE)})
    local_matches = []
    for item in alert.get("ioc_matches", []) or []:
        if isinstance(item, dict):
            local_matches.append({"indicator": item.get("indicator", item.get("matched_value", UNAVAILABLE)),
                                  "type": item.get("type", UNAVAILABLE), "provider": item.get("source", "Local IOC feed"),
                                  "confidence": item.get("confidence", UNAVAILABLE),
                                  "matched_field": item.get("matched_field", UNAVAILABLE)})
    return {"mode": mode, "virustotal": vt_rows, "local_ioc_matches": local_matches}


def build_report(results):
    """Build a backward-compatible report with derived evidence-rich views."""
    events = results.get("events", []) or []
    source_map = {}
    for event in events:
        event_id = event.get("event_id")
        if event_id is not None:
            source_map.setdefault(str(event_id), event)

    alerts = []
    unresolved_total = 0
    for original in results.get("alerts", []) or []:
        alert = dict(original)
        alert.setdefault("attack_mapping", {"mapped": False, "techniques": []})
        alert.setdefault("risk_assessment", {})
        alert.setdefault("correlation", {"correlated": False, "reason": UNAVAILABLE, "source_types": []})
        alert.setdefault("recommendations", [])
        related_ids = alert.get("related_event_ids", []) or []
        resolved = [source_map[str(event_id)] for event_id in related_ids if str(event_id) in source_map]
        unresolved = [event_id for event_id in related_ids if str(event_id) not in source_map]
        records = [_evidence_record(event) for event in resolved]
        related_ordered, related_unordered = _timeline_for(resolved)
        explanation = _explain_detection(alert, records)
        alert.update(evidence_records=records, unresolved_event_ids=unresolved,
                     unresolved_event_count=len(unresolved), detection_explanation=explanation,
                     related_timeline=related_ordered, related_timeline_unordered=related_unordered,
                     intelligence_view=_intelligence_view(alert, (results.get("analysis") or {}).get("intelligence_mode", "offline")))
        unresolved_total += len(unresolved)
        alerts.append(alert)

    timeline, timeline_unordered = _timeline_for(events)
    limitations = [
        "Heuristic alerts require analyst validation.",
        "Events with missing, invalid, or timezone-naive timestamps are not placed in chronological order.",
        "VirusTotal results may be unavailable and are not proof of compromise.",
    ]
    analysis = results.get("analysis", {}) or {}
    if any(event.get("source_type") == "linux_auth" for event in events) and not analysis.get("authlog_year"):
        limitations.append("Linux auth.log timestamps have no inferred year; time-window detections exclude those events.")
    if timeline_unordered:
        limitations.append(f"{len(timeline_unordered)} event(s) could not be ordered with timezone certainty.")
    if unresolved_total:
        limitations.append(f"{unresolved_total} related event reference(s) could not be resolved against the normalized event set.")
    if analysis.get("intelligence_mode") == "online":
        limitations.append("Online VirusTotal indicator queries may be added to its shared dataset; do not use confidential indicators.")
    summary = {**results.get("summary", {}), "total_events": len(events), "total_alerts": len(alerts),
               "unresolved_evidence_references": unresolved_total}
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "evidence_sources": sorted({event.get("source_type", "unknown") for event in events}),
        "evidence_files": analysis.get("evidence_files", []),
        "events": events,
        "alerts": alerts,
        "analysis": analysis,
        "timeline": timeline,
        "timeline_unordered": timeline_unordered,
        "timeline_metadata": {"ordered_count": len(timeline), "unordered_count": len(timeline_unordered),
                              "ordering_basis": "UTC instants only; unknown-timezone timestamps are excluded"},
        "limitations": limitations,
    }


def write_json_report(results, path):
    report = build_report(results)
    Path(path).write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    return report


def _e(value):
    return html.escape(str(_display(value)), quote=True)


def _table(headers, rows, empty="No records available."):
    if not rows:
        return f"<p class='empty'>{_e(empty)}</p>"
    head = "".join(f"<th scope='col'>{_e(header)}</th>" for header in headers)
    body = "".join("<tr>" + "".join(f"<td>{_e(row.get(key))}</td>" for key in headers) + "</tr>" for row in rows)
    return f"<div class='table-wrap'><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"


def _alert_html(alert):
    esc_json = lambda value: html.escape(json.dumps(value, ensure_ascii=False, indent=2, default=str), quote=False)
    evidence_html = []
    for record in alert.get("evidence_records", []):
        fields = [{"Field": key, "Value": value} for key, value in record["fields"].items()]
        evidence_html.append("<details class='evidence-record'><summary>" +
                             f"{_e(record['kind'])}: {_e(record['event_id'])} · {_e(record['timestamp'])}</summary>" +
                             _table(["Field", "Value"], fields) +
                             "<details><summary>Normalized and original record data</summary>" +
                             f"<h5>Normalized</h5><pre>{esc_json(record['normalized_data'])}</pre>" +
                             f"<h5>Original</h5><pre>{esc_json(record['original_data'])}</pre></details></details>")
    if alert.get("unresolved_event_count"):
        evidence_html.append(f"<p class='warning'>{alert['unresolved_event_count']} referenced event(s) could not be resolved: {_e(', '.join(map(str, alert['unresolved_event_ids'])))}</p>")
    explanation = alert.get("detection_explanation", {})
    explanation_rows = [{"Field": key.replace("_", " ").title(), "Value": value if value not in (None, "") else UNAVAILABLE}
                        for key, value in explanation.items() if key not in {"kind", "summary"}]
    intel = alert.get("intelligence_view", {})
    vt_rows = [{"Indicator": row["indicator"], "Type": row["type"], "Provider": row["provider"],
                "Reputation": row["reputation"], "Lookup status": row["lookup_status"],
                "Cache": row["cache_status"], "Confidence": row["confidence"],
                "Retrieved": row["retrieved_at"], "Reason": row["reason"]}
               for row in intel.get("virustotal", [])]
    local_rows = [{"Indicator": row["indicator"], "Type": row["type"], "Provider": row["provider"],
                   "Confidence": row["confidence"], "Matched field": row["matched_field"]}
                  for row in intel.get("local_ioc_matches", [])]
    attack = (alert.get("attack_mapping") or {}).get("techniques", [])
    risk = alert.get("risk_assessment") or {}
    correlation = alert.get("correlation") or {}
    timeline_rows = [{"Timestamp": row.get("timestamp"), "Source": row.get("source_type"),
                      "Event": row.get("event_type"), "Event ID": row.get("event_id"),
                      "Evidence file": row.get("evidence_ref")} for row in alert.get("related_timeline", [])]
    return ("<article class='finding'><h3>" + _e(alert.get("alert_id")) + " · " + _e(alert.get("title")) + "</h3>" +
            f"<p><strong>{_e(alert.get('severity'))}</strong> · Rule {_e(alert.get('rule_id'))} · Source {_e(alert.get('source_ip'))}</p>" +
            f"<p>{_e(alert.get('description'))}</p><h4>Detection explanation</h4><p>{_e(explanation.get('summary'))}</p>" +
            _table(["Field", "Value"], explanation_rows) +
            "<h4>Related evidence</h4>" + ("".join(evidence_html) or "<p>No related evidence records resolved.</p>") +
            "<h4>Related timeline (known timezone)</h4>" + _table(["Timestamp", "Source", "Event", "Event ID", "Evidence file"], timeline_rows) +
            (f"<p>{len(alert.get('related_timeline_unordered', []))} related event(s) have missing or unknown timezone and are not chronologically ordered.</p>" if alert.get("related_timeline_unordered") else "") +
            "<h4>Threat intelligence</h4><p>Online/offline mode: " + _e(intel.get("mode")) + "</p>" +
            _table(["Indicator", "Type", "Provider", "Reputation", "Lookup status", "Cache", "Confidence", "Retrieved", "Reason"], vt_rows) +
            "<h5>Local IOC matches</h5>" + _table(["Indicator", "Type", "Provider", "Confidence", "Matched field"], local_rows) +
            "<h4>MITRE ATT&CK mapping</h4>" + _table(["Technique ID", "Technique", "Tactic", "Reference"],
                [{"Technique ID": item.get("technique_id"), "Technique": item.get("technique_name"),
                  "Tactic": item.get("tactic"), "Reference": item.get("url")} for item in attack], "No mapping available.") +
            "<h4>Risk score and explanation</h4><p>" + _e(risk.get("score")) + " / 100 · " + _e(risk.get("level")) + " (priority heuristic, not probability)</p>" +
            _table(["Factor", "Points", "Reason"], [{"Factor": row.get("factor"), "Points": row.get("points"), "Reason": row.get("reason")}
                    for row in risk.get("breakdown", [])]) +
            "<h4>Correlation findings</h4><p>" + _e(correlation.get("reason")) + "; sources: " + _e(", ".join(correlation.get("source_types", []))) + "</p>" +
            "<h4>Defensive recommendations</h4><ul>" + "".join(f"<li>{_e(item)}</li>" for item in alert.get("recommendations", [])) + "</ul></article>")


def render_html_report(results):
    report = build_report(results)
    summary = report["summary"]
    evidence_files = [{"Source": item.get("source_type"), "Evidence file": item.get("evidence_ref"),
                       "Size (bytes)": item.get("size_bytes"), "SHA-256": item.get("sha256"),
                       "Hash status": item.get("hash_status")} for item in report.get("evidence_files", [])]
    finding_rows = [{"Alert": alert.get("alert_id"), "Severity": alert.get("severity"), "Rule": alert.get("rule_id"),
                     "Title": alert.get("title"), "Source IP": alert.get("source_ip"),
                     "Events": alert.get("event_count"), "First seen": alert.get("first_seen"),
                     "Last seen": alert.get("last_seen")} for alert in report["alerts"]]
    timeline_rows = [{"Timestamp": row.get("timestamp"), "Source": row.get("source_type"),
                      "Event": row.get("event_type"), "Event ID": row.get("event_id"),
                      "Evidence file": row.get("evidence_ref")} for row in report["timeline"]]
    html_doc = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width'>"
        "<title>PyHunter investigation report</title><style>body{font:15px system-ui,sans-serif;max-width:1200px;margin:2rem auto;padding:0 1rem;color:#18243a}"
        "h1,h2,h3{color:#5835a6}.table-wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;margin:.6rem 0 1rem}"
        "td,th{border:1px solid #d8e0e9;padding:.55rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#f1edfa}"
        ".finding{border:1px solid #d8e0e9;border-radius:8px;padding:1rem;margin:1rem 0}details{margin:.55rem 0}summary{cursor:pointer;font-weight:600}"
        "pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f6f7f9;padding:.8rem;border-radius:5px;max-height:28rem;overflow:auto}"
        ".empty{color:#58657a}.warning{color:#8a3b00}</style></head><body>")
    html_doc += f"<h1>PyHunter Investigation Report</h1><p>Generated {_e(report['generated_at'])}</p>"
    html_doc += "<h2>1. Executive summary</h2>" + _table(["Measure", "Value"], [
        {"Measure": "Normalized events", "Value": summary.get("total_events")},
        {"Measure": "Findings", "Value": summary.get("total_alerts")},
        {"Measure": "Unresolved evidence references", "Value": summary.get("unresolved_evidence_references", 0)},
        {"Measure": "Intelligence mode", "Value": (report.get("analysis") or {}).get("intelligence_mode", "offline")},
    ])
    html_doc += "<h2>2. Evidence sources and integrity</h2><p>" + _e(", ".join(report["evidence_sources"])) + "</p>"
    html_doc += _table(["Source", "Evidence file", "Size (bytes)", "SHA-256", "Hash status"], evidence_files)
    html_doc += "<h2>3. Investigation findings</h2>" + _table(["Alert", "Severity", "Rule", "Title", "Source IP", "Events", "First seen", "Last seen"], finding_rows, "No findings were detected.")
    html_doc += "<h2>4–11. Finding details</h2>" + ("".join(_alert_html(alert) for alert in report["alerts"]) or "<p>No finding details available.</p>")
    html_doc += "<h2>6. Investigation timeline</h2>" + _table(["Timestamp", "Source", "Event", "Event ID", "Evidence file"], timeline_rows)
    if report["timeline_unordered"]:
        unordered_rows = [{"Timestamp": row.get("timestamp") or "No timestamp", "Source": row.get("source_type"),
                           "Event": row.get("event_type"), "Event ID": row.get("event_id"),
                           "Evidence file": row.get("evidence_ref"), "Ordering status": row.get("ordering_status")}
                          for row in report["timeline_unordered"]]
        html_doc += "<h3>Events without chronological certainty</h3>" + _table(["Timestamp", "Source", "Event", "Event ID", "Evidence file", "Ordering status"], unordered_rows)
    html_doc += "<h2>12. Investigation limitations</h2><ul>" + "".join(f"<li>{_e(item)}</li>" for item in report["limitations"]) + "</ul></body></html>"
    return html_doc


def write_html_report(results, path):
    Path(path).write_text(render_html_report(results), encoding="utf-8")


def render_csv_report(results):
    output = io.StringIO(newline="")
    fields = ["alert_id", "rule_id", "title", "severity", "source_ip", "event_count", "first_seen", "last_seen", "description"]
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for alert in results.get("alerts", []):
        writer.writerow({key: _spreadsheet_safe(alert.get(key, "")) for key in fields})
    return output.getvalue()


def _spreadsheet_safe(value):
    """Prefix spreadsheet formula-like text to prevent CSV formula execution."""
    text = str(value if value is not None else "")
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) else text
