
import ipaddress


def normalize_ip(value):
    """Return a canonical IP address or None."""

    if not value:
        return None

    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def normalize_domain(value):
    """Normalize a domain name for case-insensitive matching."""

    if not value:
        return None

    value = str(value).strip().lower().rstrip(".")

    if not value or "/" in value or " " in value:
        return None

    return value


def build_ioc_index(indicators):
    """Create lookup dictionaries for fast IOC matching."""

    index = {
        "ip": {},
        "domain": {},
        "sha256": {},
    }

    for item in indicators:
        indicator_type = item.get("type")
        indicator = item.get("indicator")

        if indicator_type not in index or not indicator:
            continue

        if indicator_type == "ip":
            indicator = normalize_ip(indicator)
        elif indicator_type == "domain":
            indicator = normalize_domain(indicator)

        if indicator:
            index[indicator_type][indicator] = item

    return index


def match_event_iocs(event, ioc_index):
    """Find matching IP or domain indicators in one event."""

    matches = []

    ip_fields = ["source_ip", "destination_ip"]

    for field in ip_fields:
        value = normalize_ip(event.get(field))

        if value and value in ioc_index["ip"]:
            indicator = ioc_index["ip"][value]

            matches.append({
                **indicator,
                "matched_value": value,
                "matched_field": field,
            })

    metadata = event.get("metadata") or {}
    dns_query = (
        metadata.get("dns_query")
        or metadata.get("query")
    )

    domain = normalize_domain(dns_query)

    if domain and domain in ioc_index["domain"]:
        indicator = ioc_index["domain"][domain]

        matches.append({
            **indicator,
            "matched_value": domain,
            "matched_field": "dns_query",
        })

    return matches

