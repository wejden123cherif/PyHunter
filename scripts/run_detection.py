
import json
from pathlib import Path

from pyhunter.pipeline import run_full_pipeline


Path("reports").mkdir(exist_ok=True)

results = run_full_pipeline(
    pcap_path="data/samples/sample.pcap",
    authlog_path="data/samples/auth.log",
    # Uncomment when your EVTX sample is ready:
    # evtx_path="data/samples/Security.evtx",
)

with open(
    "reports/detection_results.json",
    "w",
    encoding="utf-8",
) as output:
    json.dump(results, output, indent=4, ensure_ascii=False)

print("\n========== DETECTION SUMMARY ==========")
print("Events:", results["summary"]["total_events"])
print("Alerts:", results["summary"]["total_alerts"])

for alert in results["alerts"]:
    print(
        f"[{alert['severity'].upper()}] "
        f"{alert['title']} | "
        f"Source: {alert['source_ip']}"
    )

print("\n[+] Results saved to reports/detection_results.json")

