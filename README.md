# PyHunter

> **PyHunter — local-first threat hunting for PCAP, Linux authentication logs, and Windows EVTX.**

![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Flask](https://img.shields.io/badge/web-Flask-lightgrey)
![Scapy](https://img.shields.io/badge/network-Scapy-orange)
![MITRE ATT&CK](https://img.shields.io/badge/framework-MITRE%20ATT%26CK-red)
![Tests](https://img.shields.io/badge/tests-56%20passed-brightgreen)

PyHunter is a local-first threat-hunting and investigation toolkit for authorized PCAP/PCAPNG captures, Linux authentication logs, and Windows Security EVTX files. A shared Python pipeline powers the Flask dashboard and command-line interface (CLI), producing evidence-linked findings for analyst review.

> **Use only synthetic data or evidence you are explicitly authorized to analyze.** PyHunter is an academic and lab investigation aid. Alerts and heuristic scores are leads for review; they do not confirm compromise, attribute an actor, or perform containment.

## Cybersecurity dimensions

| Dimension | What PyHunter demonstrates |
|---|---|
| **Detection Engineering** | Validated external YAML rules; SSH and RDP brute-force, Windows failed-logon, port-scan, and high-entropy DNS detections; configurable thresholds, time windows, severity, and rule-based explanations. |
| **Cyber Threat Intelligence** | Local JSON IOC matching, optional VirusTotal v3 lookups, a persistent SQLite TTL cache, and a default offline mode. |
| **Digital Forensic Investigation** | Source-aware event normalization, raw-record retention, evidence references, packet and EVTX record numbers, timestamp-aware timelines, and SHA-256 file hashes. Hashes support integrity checks; by themselves they do **not** establish acquisition authenticity or a complete forensic chain of custody. |
| **SOC Operations and Incident Response** | Finding correlation, MITRE ATT&CK context, explainable priority scoring, defensive recommendations, case-oriented reports, and an incident response procedure. PyHunter does not isolate hosts, block indicators, or otherwise contain incidents. |

## How the architecture works

The web dashboard and CLI use the same pipeline so the core analysis is consistent across both entry points.

```mermaid
flowchart TD
    subgraph Inputs[Analyst-provided evidence]
        P[PCAP / PCAPNG]
        L[Linux auth.log]
        E[Windows Security EVTX]
    end

    P --> R[Source readers<br/>Scapy · auth.log parser · python-evtx]
    L --> R
    E --> R
    R --> N[Normalize events<br/>common schema · stable event IDs · raw records]
    N --> D[Detection engine<br/>validated YAML rules · explanations from loaded configuration]
    D --> I[Threat intelligence<br/>local IOC feed · optional VirusTotal · SQLite cache]
    I --> A[Investigation enrichment<br/>correlation · ATT&CK mapping · risk factors · recommendations]
    A --> C[Evidence resolution and timeline<br/>event references · packet/record numbers · timezone-aware ordering]
    C --> F[Report-ready case<br/>file provenance: name · size · SHA-256]

    F --> W[Flask dashboard]
    F --> CLI[CLI]
    W --> OUT[JSON · CSV · standalone HTML]
    CLI --> OUT2[JSON · standalone HTML]
```

### Investigation example

The checked-in synthetic authentication log can be analyzed offline:

```powershell
python -m pyhunter.cli --authlog data/samples/simulation_auth.log --year 2026 --timezone UTC --intelligence offline --output-dir reports
```

In a verified local run, this produced 7 normalized events and one high-severity SSH brute-force finding (`PYH-001`) involving the documentation-only address `198.51.100.23`. The finding referenced 6 triggering events, mapped to MITRE ATT&CK `T1110`, matched one local IOC, and received a rule-based risk score of 72/100. This is a synthetic demonstration, not a claim that the address is malicious or that the score estimates probability of compromise.

### Investigation and evidence handling

- Normalized event IDs are resolved back to human-readable source-specific fields. Reports show expandable normalized and original records when available, and identify related IDs that could not be resolved.
- PCAP events include a one-based packet number when available; Windows EVTX records include their record number. These references help an analyst locate evidence in the supplied source file.
- Each input file is listed with its name, size, and SHA-256 digest when hashing succeeds. The digest identifies the bytes PyHunter hashed. It does not prove who acquired the file, when it was acquired, that it was unchanged before hashing, or that custody was continuously controlled.
- Timestamps with known timezone information are normalized and ordered in the investigation timeline. Events with missing or unknown timezone information are kept separate rather than presented as confidently chronological. For Linux `auth.log`, supply the year and timezone when known.
- Detection explanations report configured thresholds and measurements from the rule used. High-entropy DNS is a heuristic, not proof of tunneling or command and control.
- HTML output escapes evidence-derived text. VirusTotal lookups are opt-in; online indicator submissions may be added to VirusTotal's shared dataset. Do not submit confidential indicators.

## Detection coverage

Rules ship in [`pyhunter/rules/rules.yaml`](pyhunter/rules/rules.yaml) and are loaded with YAML `safe_load` and validated against supported detector types. Select a different rule file with `--rules` or `PYHUNTER_RULES`.

| Rule | Behavior | Notes |
|---|---|---|
| `PYH-001` | SSH authentication brute-force pattern | Repeated failed SSH attempts from one source within a configured time window. |
| `PYH-002` | Port scanning pattern | Distinct destination ports contacted by one source in a configured window. When TCP flags are available, initial SYN attempts are counted. |
| `PYH-003` | Repeated Windows logon failures | Event ID 4625 failures grouped by source and time window. |
| `PYH-004` | RDP brute-force pattern | Event ID 4625 with LogonType 10 (RemoteInteractive), grouped by source and time window. |
| `PYH-005` | High-entropy DNS label | Configurable label-length and Shannon-entropy heuristic; investigate benign generated names as possible false positives. |

Shipped defaults: SSH failures, 5 in 5 minutes (high); port scan, 8 distinct destination ports in 1 minute (medium); Windows Event ID 4625 failures, 5 in 5 minutes (medium); RDP Event ID 4625 with LogonType 10, 5 in 5 minutes (high); and DNS labels with entropy above 3.5 and length at least 12 (medium, evaluated per event). These are configurable heuristics, not universal baselines.

See [Detection Rules](docs/DETECTION_RULES.md) for configuration and limitations. Supported detectors are explicit; YAML cannot define or execute arbitrary detection code.

## Quick start

Python 3.11 or later is required. The project has been verified with Python 3.12.10 on Windows.

```powershell
git clone https://github.com/wejden123cherif/PyHunter.git
cd PyHunter
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
python -m pip install pytest
```

On macOS/Linux, create and activate the virtual environment with `python3 -m venv .venv` and `source .venv/bin/activate`.

### Run a local web dashboard

```powershell
python app.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000), register a local account, and upload one or more evidence files. The web application supports PCAP/PCAPNG, Linux `.log`/`.txt`, Windows `.evtx`, and an optional custom JSON IOC feed. Flask limits each upload request body to 128 MiB total. The local user database is `data/pyhunter_users.sqlite3`; saved web reports are under `reports/`.

The dashboard includes a sample library and a simulation panel. Project samples include a port-scan capture, authentication logs, a Windows Security EVTX sample, and a synthetic IOC feed. For public release, confirm provenance, licensing, and sanitization of every sample file, particularly binary EVTX data.

### Run the CLI

The CLI and web app call the same analysis pipeline. When both formats are selected (the default), the CLI writes `pyhunter-report.json` and `pyhunter-report.html` to `reports/`.

```powershell
python -m pyhunter.cli `
  --pcap data/samples/sample.pcap `
  --authlog data/samples/simulation_auth.log `
  --year 2026 --timezone UTC `
  --intelligence offline `
  --output-dir reports
```

Analyze EVTX evidence with `--evtx path\to\Security.evtx`; use `--rules path\to\rules.yaml` for another validated rule configuration or `--ioc-feed path\to\iocs.json` for a local feed. Use `--json` or `--html` to write only that CLI format. CSV alert export is available from the web report library; the CLI currently writes JSON and HTML only.

For online VirusTotal enrichment, create a local `.env` file from `.env.example` and set `VIRUSTOTAL_API_KEY`, then pass `--intelligence online` (or select online mode in the dashboard). Offline mode is the default and makes no VirusTotal requests. Private, reserved, synthetic, and invalid IP indicators are not submitted. Public IP or domain lookups disclose those indicators to an external service; respect organizational policy and VirusTotal's terms. Keep real credentials out of source control.

### Use the readers directly

```python
from pyhunter.ingestion.authlog_reader import read_authlog
from pyhunter.ingestion.evtx_reader import read_evtx
from pyhunter.ingestion.pcap_reader import read_pcap

auth_events = read_authlog(
    "data/samples/simulation_auth.log",
    year=2026,
    timezone_name="UTC",
)
windows_events = read_evtx("data/samples/Security.evtx")
network_events = read_pcap("data/samples/sample.pcap")
```

Reader functions return lists of event dictionaries. `auth.log` timestamps may remain unknown if year/timezone information is omitted. EVTX currently focuses on Windows failed-logon Event ID 4625. Refer to the rule and requirements documentation for detection and evidence limitations.

## Reports and exports

| Surface | Formats | Details |
|---|---|---|
| Dashboard report library | JSON, CSV, standalone HTML | JSON and HTML include investigation detail; CSV retains alert-oriented columns. Reports are scoped to the authenticated local account. |
| CLI | JSON, standalone HTML | Writes both by default; `--json` and `--html` select one format. |

The report model includes findings, source-linked evidence, detection explanations, known-timezone timelines, unordered-event notices, intelligence views, provenance, and limitations. JSON retains the established top-level event/alert/summary content and adds investigation fields. The project does not generate Markdown reports.

## Technology stack

| Area | Technologies |
|---|---|
| Language and packaging | Python 3.11+, setuptools, `pyproject.toml` console entry point |
| Network evidence | Scapy |
| Windows event evidence | python-evtx |
| Rules and feeds | PyYAML, JSON |
| Web application | Flask, Jinja templates, Werkzeug password hashing, CSRF validation |
| Threat intelligence | VirusTotal v3 via Requests; SQLite TTL cache and local IOC feed |
| Persistence and provenance | SQLite for local accounts/cache; SHA-256 via Python standard library |
| Quality checks | pytest |

## Tests

Run the tests from the repository root:

```powershell
python -m pytest -v
```

Latest local verification: **56 passed in 4.16 seconds** with Python 3.12.10 and pytest 9.2.0 on Windows. The tests exercise parsers, normalization, detection configuration and rules, mocked VirusTotal/cache behavior, offline behavior, evidence resolution, report escaping and compatibility, timestamps, provenance, dashboard behavior, and web CSRF/report ownership. No VirusTotal key or live service call is required for this suite. See [test notes](docs/TESTING.md).

## Project layout

```text
app.py                      Flask dashboard and local account/report routes
pyhunter/
  cli.py                    Command-line entry point
  ingestion/                PCAP, auth.log, and EVTX readers
  normalization/            Common event schema and event identifiers
  detection/                Detection engine and YAML rule validation
  rules/                    Default YAML rules
  intelligence/             Local IOC, VirusTotal, ATT&CK, correlation, risk
  reporting/                Investigation model and JSON/CSV/HTML renderers
templates/                  Dashboard and expandable finding evidence
data/samples/               Project sample evidence
data/intelligence/          Default local IOC feed
docs/                       Architecture, requirements, rules, response, demo
tests/                      Parser, pipeline, report, and web tests
```

## Academic deliverables and demonstrated skills

The project includes a [requirements traceability matrix](docs/REQUIREMENTS_TRACEABILITY.md), [investigation report outline](docs/INVESTIGATION_REPORT.md), [incident response procedure](docs/INCIDENT_RESPONSE.md), [detection rule guide](docs/DETECTION_RULES.md), [architecture notes](docs/ARCHITECTURE.md), and [safe demo guide](docs/DEMO_GUIDE.md).

Skills demonstrated include security log and packet parsing; event normalization; detection rule design and validation; IOC enrichment and API integration; evidence provenance and timestamp handling; ATT&CK mapping and alert correlation; explainable risk prioritization; secure web application patterns; CLI/package design; report generation; automated testing; and incident response documentation.

## Publication readiness and attribution

- The local `.env`, account database, intelligence cache, and generated reports are ignored by Git. `.env.example` contains placeholders only. A scan of tracked files found no API-key, access-token, or private-key patterns, and no `.env` file appears in the Git history examined for this checkout.
- Sample PCAP, EVTX, log, and IOC data are tracked project assets. Before publishing or distributing them, verify that each is synthetic or authorized, sanitized, and licensed for redistribution. Avoid including real user logs, credentials, personal data, or confidential indicators in reports or commits.
- The dashboard is designed for local academic use. Do not expose it directly to the public internet without a separate production security review and deployment hardening.
- SHA-256 hashes are useful integrity identifiers but are not a substitute for acquisition records, secure evidence storage, access logs, signed manifests, or documented custody transfers.
- Git history includes commits attributed to Maram Raboudi and Wejden Cherif, using personal-email and GitHub noreply identities. Review the public-facing email attribution before publication; changing historical commit identity requires deliberate history rewriting. No root `LICENSE` file was present in this checkout, so add an appropriate license before inviting reuse or redistribution.
- `pyhunter.egg-info/` packaging metadata is tracked and currently modified alongside the implementation. Regenerate and review it from the final package configuration before creating a release, or stop tracking generated metadata if that is the project's packaging policy.

## Screenshots

Screenshots were not captured in this workspace. For the GitHub page, capture genuine views from a local run using only the checked-in synthetic evidence, then add them under `docs/images/` and link them here:

| Suggested file | View to capture |
|---|---|
| `docs/images/dashboard-overview.png` | Dashboard overview after signing in with a local demo account. |
| `docs/images/investigation-findings.png` | Synthetic findings with severity, ATT&CK mapping, and score explanation. |
| `docs/images/evidence-details.png` | Expanded normalized and original evidence with source references. |
| `docs/images/report-library.png` | Report library showing JSON, CSV, and HTML exports. |

Inspect screenshots for usernames, local paths, credentials, real indicators, and personal or confidential evidence before committing them.

## Portfolio summary

**Repository description (under 160 characters):** Local-first Python threat-hunting toolkit for PCAP, Linux auth.log, and Windows EVTX with YAML detections, IOC enrichment, and forensic reports.

**Suggested repository topics:** `cybersecurity`, `threat-hunting`, `soc`, `digital-forensics`, `incident-response`, `mitre-attack`, `python`, `flask`, `scapy`, `virus-total`, `security-analytics`.

**CV project entry:** PyHunter — CyberOps Threat Hunting Toolkit, TEK-UP University.

- Built a shared Python pipeline for PCAP, Linux authentication logs, and Windows EVTX with configurable YAML detections and MITRE ATT&CK context.
- Added local IOC matching, opt-in VirusTotal enrichment with persistent SQLite caching and offline mode, plus explainable correlation and risk factors.
- Implemented a Flask investigation dashboard, CLI, evidence-linked JSON/CSV/HTML reports, and a pytest suite (56 passing tests).

**LinkedIn project description:** Academic SOC threat-hunting toolkit that analyzes authorized network and host evidence, applies configurable detection rules, enriches indicators, and produces evidence-linked investigation reports for analyst review.

Created by **Maram Raboudi and Wejden Cherif** for the CyberOps Project 2 academic work at TEK-UP University. See the [repository history](https://github.com/wejden123cherif/PyHunter/commits/main) for commit-level attribution.
