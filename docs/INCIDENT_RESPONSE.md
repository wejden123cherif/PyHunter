# Incident response procedure

This procedure uses the professor-requested operational checklist of preparation; detection and analysis; containment; eradication and recovery; and post-incident activity. For current alignment, NIST SP 800-61 Rev. 3 (final, April 2025) supersedes Rev. 2 and integrates incident response with the six CSF 2.0 Functions. Govern, Identify, and Protect support preparation; Detect, Respond, and Recover form the incident-response cycle; improvement is continuous. Rev. 2 phase names remain useful as a teaching checklist, but should not be represented as the current Rev. 3 lifecycle. See [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) and the [NIST incident response project](https://csrc.nist.gov/projects/incident-response).

## Preparation

Authorize collection, define scope and evidence handling, record system clocks and timezones, protect original captures/logs, and use synthetic or explicitly authorized lab data. Configure detection thresholds and local IOC feeds. Keep credentials out of source control.

## Detection and analysis

Run PyHunter in offline mode first. Record input provenance, hashes, analyst, acquisition time, year/timezone assumptions, rules version, tool version, and report. Validate alerts against raw evidence and independent sources. Distinguish **suspected behavior** from a **confirmed incident**; a score or heuristic alone does not confirm compromise.

## Containment

PyHunter does not contain systems. A responsible incident commander may isolate a host, block an indicator, disable an account, or restrict remote access under the organization's authority and change process. Preserve evidence before action when feasible and document approvals and impact.

## Eradication and recovery

Use trusted procedures to remove persistence, rotate credentials or keys, patch the cause, restore from known-good sources, and monitor recovery. Validate service integrity and retain a timeline.

## Post-incident activity

Document scope, impact, decisions, lessons, detection gaps, and corrective owners. Update rules only after validating false-positive impact. Retain evidence and reports according to policy.

ATT&CK describes observed adversary tactics and techniques, such as brute force (T1110), service discovery (T1046), or DNS protocol use (T1071.004). The Cyber Kill Chain is a stage-oriented model (reconnaissance through actions on objectives). These are complementary analytic lenses, not proof that every stage occurred. Mapping an alert does not establish actor intent or incident status.
