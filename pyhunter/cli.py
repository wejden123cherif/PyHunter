"""Command line interface for the shared PyHunter analysis pipeline."""
import argparse
import logging
from pathlib import Path

from pyhunter.pipeline import run_full_pipeline
from pyhunter.reporting.html_report import write_html_report
from pyhunter.reporting.json_exporter import write_json_report


def build_parser():
    parser = argparse.ArgumentParser(prog="pyhunter", description="Analyze authorized PCAP, Linux auth.log, and Windows EVTX evidence.")
    parser.add_argument("--pcap", help="PCAP or PCAPNG evidence file")
    parser.add_argument("--authlog", help="Linux authentication log")
    parser.add_argument("--evtx", help="Windows Security EVTX file")
    parser.add_argument("--rules", help="External YAML rule configuration")
    parser.add_argument("--ioc-feed", help="Local JSON IOC feed")
    parser.add_argument("--year", type=int, help="Year for syslog auth.log timestamps")
    parser.add_argument("--timezone", help="IANA timezone for syslog auth.log timestamps (for example Europe/Berlin)")
    parser.add_argument("--intelligence", choices=("offline", "online"), default="offline", help="VirusTotal mode (offline is the default)")
    parser.add_argument("--output-dir", default="reports", help="Report output directory")
    exports = parser.add_mutually_exclusive_group()
    exports.add_argument("--html", dest="export_format", action="store_const", const="html", help="Write HTML report only")
    exports.add_argument("--json", dest="export_format", action="store_const", const="json", help="Write JSON report only")
    parser.set_defaults(export_format="both")
    parser.add_argument("--verbose", action="store_true", help="Enable informational logging")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not any((args.pcap, args.authlog, args.evtx)):
        parser.error("provide at least one of --pcap, --authlog, or --evtx")
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING, format="%(levelname)s: %(message)s")
    output = Path(args.output_dir); output.mkdir(parents=True, exist_ok=True)
    try:
        default_feed = Path(__file__).resolve().parents[1] / "data" / "intelligence" / "iocs.json"
        results = run_full_pipeline(pcap_path=args.pcap, authlog_path=args.authlog, evtx_path=args.evtx,
                                    ioc_feed_path=args.ioc_feed or str(default_feed), rules_path=args.rules,
                                    intelligence_mode=args.intelligence, authlog_year=args.year, authlog_timezone=args.timezone,
                                    evidence_names={key: Path(value).name for key, value in
                                                    (("pcap", args.pcap), ("authlog", args.authlog), ("evtx", args.evtx)) if value})
        if args.export_format in {"both", "json"}:
            write_json_report(results, output / "pyhunter-report.json")
        if args.export_format in {"both", "html"}:
            write_html_report(results, output / "pyhunter-report.html")
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(2, f"pyhunter: error: {error}\n")
    print(f"Analysis complete: {len(results['events'])} events, {len(results['alerts'])} alerts")
    print(f"Reports written to: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
