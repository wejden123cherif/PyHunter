
import json
from pathlib import Path

from pyhunter.pipeline import run_full_pipeline


Path("reports").mkdir(exist_ok=True)

results = run_full_pipeline(
    pcap_path="data/samples/sample.pcap",
    authlog_path="data/samples/auth.log",
    # Uncomment when your EVTX sample is available:
    # evtx_path="data/samples/Security.evtx",
    ioc_feed_path="data/intelligence/iocs.json",
)

with open(
    "reports/final_results.json",
    "w",
    encoding="utf-8",
) as output:
    json.dump(
        results,
        output,
        indent=4,
        ensure_ascii=False,
    )


print("\n========== PYHUNTER RESULTS ==========")

for key, value in results["summary"].items():
    print(f"{key}: {value}")

print("\n========== SECURITY ALERTS ==========")

for alert in results["alerts"]:
    print(f"\nRule: {alert['rule_id']}")
    print(f"Title: {alert['title']}")
    print(f"Severity: {alert['severity']}")
    print(f"Source IP: {alert['source_ip']}")
    print(
        "IOC matched:",
        alert["threat_intelligence"]["enriched"],
    )

print("\n[+] Complete results saved to reports/final_results.json")

