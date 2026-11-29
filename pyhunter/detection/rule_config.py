"""Safe loader and validation for external detection rules."""
from dataclasses import dataclass
from pathlib import Path

import yaml
import os
import re


SUPPORTED_TYPES = {"ssh_brute_force", "port_scan", "windows_auth_failure", "rdp_brute_force", "dns_entropy"}
SEVERITIES = {"low", "medium", "high", "critical"}


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    title: str
    enabled: bool
    data_source: str
    detection_type: str
    threshold: int
    window_minutes: int
    severity: str
    technique: str | None = None
    description: str = ""
    entropy_threshold: float = 3.5
    minimum_label_length: int = 12


def load_rules(path: str | Path | None = None) -> list[DetectionRule]:
    """Load and validate a rule list; expressions and custom code are not accepted."""
    source = Path(path or os.environ.get("PYHUNTER_RULES") or Path(__file__).resolve().parents[1] / "rules" / "rules.yaml")
    try:
        with source.open(encoding="utf-8") as stream:
            raw = yaml.safe_load(stream)
    except (OSError, yaml.YAMLError) as error:
        raise ValueError(f"Unable to load rules from {source}: {error}") from error
    if not isinstance(raw, dict) or not isinstance(raw.get("rules"), list):
        raise ValueError("Rule configuration must contain a 'rules' list")
    rules, seen = [], set()
    required = {"rule_id", "title", "enabled", "data_source", "detection_type", "threshold", "window_minutes", "severity"}
    for index, item in enumerate(raw["rules"]):
        if not isinstance(item, dict) or required - item.keys():
            missing = sorted(required - item.keys()) if isinstance(item, dict) else sorted(required)
            raise ValueError(f"Rule {index + 1} is invalid; missing fields: {', '.join(missing)}")
        rid, kind = item["rule_id"], item["detection_type"]
        if not isinstance(rid, str) or not rid.strip() or rid in seen:
            raise ValueError(f"Rule {index + 1} has an empty or duplicate rule_id: {rid!r}")
        if not isinstance(kind, str) or kind not in SUPPORTED_TYPES:
            raise ValueError(f"Rule {rid} uses unsupported detection_type: {kind!r}")
        if not isinstance(item["enabled"], bool):
            raise ValueError(f"Rule {rid} enabled must be a boolean")
        if type(item["threshold"]) is not int or item["threshold"] < 1 or type(item["window_minutes"]) is not int or item["window_minutes"] < 1:
            raise ValueError(f"Rule {rid} threshold and window_minutes must be positive integers")
        if not isinstance(item["severity"], str) or item["severity"] not in SEVERITIES:
            raise ValueError(f"Rule {rid} severity must be one of {sorted(SEVERITIES)}")
        if not isinstance(item["title"], str) or not item["title"].strip() or not isinstance(item["data_source"], str):
            raise ValueError(f"Rule {rid} title and data_source must be non-empty strings")
        allowed_source = {"ssh_brute_force": "linux_auth", "port_scan": "pcap", "windows_auth_failure": "windows_evtx", "rdp_brute_force": "windows_evtx", "dns_entropy": "pcap"}[kind]
        if item["data_source"] != allowed_source:
            raise ValueError(f"Rule {rid} data_source must be {allowed_source!r} for {kind}")
        if item.get("technique") is not None and (not isinstance(item["technique"], str) or not re.fullmatch(r"T\d{4}(?:\.\d{3})?", item["technique"])):
            raise ValueError(f"Rule {rid} technique must be a MITRE ATT&CK technique ID")
        entropy = item.get("entropy_threshold", 3.5)
        min_length = item.get("minimum_label_length", 12)
        if isinstance(entropy, bool) or not isinstance(entropy, (int, float)) or not 0 <= entropy <= 8 or type(min_length) is not int or not 1 <= min_length <= 63:
            raise ValueError(f"Rule {rid} has invalid DNS entropy settings")
        if not isinstance(item.get("description", ""), str):
            raise ValueError(f"Rule {rid} description must be a string")
        rules.append(DetectionRule(**{key: item[key] for key in DetectionRule.__dataclass_fields__ if key in item}))
        seen.add(rid)
    return rules
