
import json
from pathlib import Path
from datetime import datetime, timezone


def is_expired(item):
    """Check whether an IOC indicator has expired."""

    expires_at = item.get("expires_at")

    # Indicators without an expiration date remain valid.
    if not expires_at:
        return False

    # Invalid expiration formats are treated as expired.
    if not isinstance(expires_at, str):
        return True

    try:
        value = datetime.fromisoformat(
            expires_at.replace("Z", "+00:00")
        )

        # Timezone-naive timestamps are considered invalid.
        if value.tzinfo is None:
            return True

        return value <= datetime.now(timezone.utc)

    except (ValueError, TypeError):
        return True


def load_ioc_feed(feed_path):
    """Load, validate, and filter IOC indicators."""

    feed_file = Path(feed_path)

    if not feed_file.exists():
        raise FileNotFoundError(
            f"IOC feed not found: {feed_path}"
        )

    with open(feed_file, "r", encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError(
            "Invalid IOC feed format: expected a JSON object."
        )

    indicators = data.get("indicators", [])

    if not isinstance(indicators, list):
        raise ValueError(
            "Invalid IOC feed: 'indicators' must be a list."
        )

    valid_indicators = []
    expired_count = 0

    for item in indicators:

        # Validate indicator structure.
        if not isinstance(item, dict):
            continue

        # Use 'indicator', not 'value'.
        if not item.get("type") or not item.get("indicator"):
            continue

        # Exclude expired or invalid expiration dates.
        if is_expired(item):
            expired_count += 1
            continue

        valid_indicators.append(item)

    print(
        f"[+] Loaded {len(valid_indicators)} valid IOC indicators."
    )

    print(
        f"[+] Expired indicators skipped: {expired_count}"
    )

    # Preserve original feed metadata and add statistics.
    return {
        **data,
        "indicators": valid_indicators,
        "total_indicators": len(indicators),
        "valid_indicators": len(valid_indicators),
        "expired_indicators": expired_count,
    }
