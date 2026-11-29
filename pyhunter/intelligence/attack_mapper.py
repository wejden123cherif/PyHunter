
ATTACK_MAPPINGS = {
    "PYH-001": {
        "framework": "MITRE ATT&CK",
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "PYH-002": {
        "framework": "MITRE ATT&CK",
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "url": "https://attack.mitre.org/techniques/T1046/",
    },
    "PYH-003": {
        "framework": "MITRE ATT&CK",
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "PYH-004": {
        "framework": "MITRE ATT&CK", "technique_id": "T1110",
        "technique_name": "Brute Force", "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "PYH-005": {
        "framework": "MITRE ATT&CK", "technique_id": "T1071.004",
        "technique_name": "DNS", "tactic": "Command and Control",
        "url": "https://attack.mitre.org/techniques/T1071/004/",
    },
}


def map_alert_to_attack(alert):
    """Return ATT&CK context for a detection rule."""

    rule_id = alert.get("rule_id")

    mapping = ATTACK_MAPPINGS.get(rule_id)

    if mapping is None:
        technique_id = (alert.get("metadata") or {}).get("mitre_technique")
        if isinstance(technique_id, str) and technique_id.startswith("T"):
            parts = technique_id[1:].split(".")
            if len(parts) == 1 and parts[0].isdigit():
                url = f"https://attack.mitre.org/techniques/{technique_id}/"
            elif len(parts) == 2 and all(part.isdigit() for part in parts):
                url = f"https://attack.mitre.org/techniques/{parts[0]}/{parts[1]}/"
            else:
                url = None
            if url:
                mapping = {"framework": "MITRE ATT&CK", "technique_id": technique_id,
                           "technique_name": "Configured technique", "tactic": "See ATT&CK",
                           "url": url}

    if not mapping:
        return {
            "mapped": False,
            "techniques": [],
        }

    return {
        "mapped": True,
        "techniques": [mapping],
    }

