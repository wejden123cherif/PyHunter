# Detection rules

Rules live in `pyhunter/rules/rules.yaml` and load through PyYAML `safe_load`. The loader checks required fields, unique IDs, supported detector names, severity, positive thresholds/windows, and DNS entropy bounds. It never evaluates expressions or executes YAML content. Set `PYHUNTER_RULES` or use CLI `--rules` to select another file.

| ID | Behavior | Grouping and interpretation | ATT&CK |
|---|---|---|---|
| PYH-001 | SSH failed-login burst | Source IP; rolling configured window; only failure outcomes count | T1110 Brute Force |
| PYH-002 | Port scan | Source IP; distinct destination ports across network events in the time window; TCP/UDP supported where the PCAP reader extracts ports | T1046 Network Service Discovery |
| PYH-003 | Windows failed logons | Source IP; repeated Event ID 4625 failures | T1110 Brute Force |
| PYH-004 | RDP failed logons | Source IP; Event ID 4625 with LogonType 10 (RemoteInteractive) | T1110 Brute Force |
| PYH-005 | High-entropy DNS label | Per-query DNS labels only; label length and Shannon entropy are configurable | T1071.004 DNS (behavioral context only) |

Port scanning groups events by source IP across **both TCP and UDP**, counting distinct destination port numbers within the window regardless of destination host or response/connection outcome. When TCP flags are available, only initial SYN attempts are counted; UDP packets are retained, and captures without flags remain eligible. Thus repeated contacts to the same port do not increase the count, while a busy client or port sweep across hosts can create false positives. The PCAP reader extracts TCP and UDP ports; other transports are unsupported. Incomplete capture, distributed sources, or packets without IP/transport decoding can cause misses. DNS entropy can flag benign generated names and does not establish tunneling or command and control. Windows RDP detection depends on successful collection of relevant Security auditing events, logon type, and source IP; NAT, proxies, missing audit policy, and other Windows versions affect attribution. Alerts are investigative leads, not confirmed incidents.
