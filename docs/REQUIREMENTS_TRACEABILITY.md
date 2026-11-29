# Requirements traceability

| Requirement | Implementation | Status / limitation |
|---|---|---|
| PCAP, Linux auth.log, Windows EVTX ingestion | `pyhunter/ingestion/` | Implemented; EVTX reader currently extracts 4625 only. |
| Common normalized events, evidence retention, deterministic IDs | `pyhunter/normalization/event_normalizer.py`, `pyhunter/pipeline.py` | Implemented; event IDs are retained; evidence references and packet/record references are separate; original files receive SHA-256 provenance. |
| Analyst-specified auth log year and timezone | `read_authlog`, CLI and dashboard | Implemented; missing year/timezone remains unknown rather than being inferred. |
| External validated YAML detection rules | `rules/rules.yaml`, `pyhunter/detection/rule_config.py` | Implemented; only listed detection types are supported. |
| SSH brute force, port scan, Windows and RDP failures | `pyhunter/detection/rules.py` | Implemented; RDP relies on Event ID 4625 LogonType 10 evidence. |
| High-entropy DNS label heuristic | `detect_suspicious_dns` | Implemented; heuristic is not proof of tunneling or C2. |
| Local IOC feeds | `pyhunter/intelligence/` | Existing matching retained. |
| VirusTotal v3, persistent cache, offline mode | `pyhunter/intelligence/virustotal.py` | Implemented; VT account quotas and data availability remain external limitations. |
| Shared CLI and web analysis pipeline | `pyhunter/cli.py`, `app.py`, `pyhunter/pipeline.py` | Implemented. |
| JSON, standalone HTML, CSV reports | `pyhunter/reporting/reports.py`, `templates/finding_details.html` | Implemented; event IDs resolve to source-specific evidence, explanations use configured rule values, timeline separates unordered timestamps, and readable intelligence views are shared by Flask and HTML. JSON adds fields; CSV columns remain compatible. |
| Authentication, report ownership, CSRF, upload limits | `app.py`, templates | Implemented; intended for local academic use, not hardened internet hosting. |
| Academic response and demonstration documents | `docs/` | Added; no incident or test outcomes are fabricated. |
| Python 3.11 | `pyproject.toml` | Declared minimum; environment audit used Python 3.12. |
| Automated validation | `tests/` | Existing tests retained; expanded tests and verification are deferred to the requested verification pass. |
