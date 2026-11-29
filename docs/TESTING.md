# Testing

Run `python -m pytest -q` from the repository root. Use only synthetic evidence and mock any external HTTP calls. The VirusTotal API key and internet access are not needed for offline operation.

The suite includes EVTX reader-to-normalizer IP retention; timestamps and timezone handling; rule validation; RDP and DNS behavior; mocked VirusTotal/cache and offline behavior; report evidence resolution, source-specific rendering, timeline ordering, rule explanations, HTML escaping, JSON/CSV compatibility, SHA-256 provenance, dashboard rendering, synthetic full-pipeline execution, and web CSRF/report ownership checks. Existing tests cover SSH, port scans, Windows failures, local IOC matching, ATT&CK/correlation/risk context, and reader behavior.

Verification on Windows, Python 3.12.10, pytest 9.2.0: `python -m pytest -q` completed with **56 passed in 3.72 seconds** during the current repository review. The EVTX source-IP integration test stops after the first fixture that contains the required evidence instead of parsing an additional 21 MB fixture unnecessarily.
