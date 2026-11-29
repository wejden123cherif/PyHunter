# Demonstration guide

1. Install with `python -m pip install -e .`.
2. Start the local dashboard with `python app.py`, create a local account, and sign in.
3. Run the bundled safe simulation (declared sample time assumption: 2026 UTC) or use the CLI on `data/samples/simulation_auth.log` with `--year 2026 --timezone UTC --intelligence offline --output-dir reports`.
4. Download JSON, CSV, and standalone HTML reports. Point out event IDs, rule IDs, timestamps, related evidence, severity, risk breakdown, local IOC results, and limitations.
5. Edit `pyhunter/rules/rules.yaml` threshold values and repeat the same synthetic input to demonstrate configuration without editing Python.
6. Explain RDP's LogonType 10 constraint and DNS entropy as a triage heuristic. Compare ATT&CK behavior mappings with the Kill Chain stages only where evidence supports a relationship.
7. If showing VirusTotal online, use a lab-authorized public indicator and a properly protected API key. Do not send private, confidential, or synthetic lab indicators; VirusTotal states that queried indicators may be added to its dataset. Offline mode is the safe default.

Never claim an alert proves compromise. No containment action is performed by PyHunter.
