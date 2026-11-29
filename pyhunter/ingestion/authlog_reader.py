
import re
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


SYSLOG_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<process>\S+?)(?:\[\d+\])?:\s+"
    r"(?P<message>.*)$"
)


# Failed password attempts, including invalid usernames
FAILED_PASSWORD = re.compile(
    r"Failed password for "
    r"(?:(?P<invalid_user>invalid user)\s+)?"
    r"(?P<username>\S+) from "
    r"(?P<ip>\S+) port (?P<port>\d+)"
)


# Successful SSH authentication
ACCEPTED_PASSWORD = re.compile(
    r"Accepted (?:password|publickey) for "
    r"(?P<username>\S+) from "
    r"(?P<ip>\S+) port (?P<port>\d+)"
)


# Explicit invalid user messages
INVALID_USER = re.compile(
    r"Invalid user (?P<username>\S+) from "
    r"(?P<ip>\S+)"
)


def read_authlog(file_path, year=None, timezone_name=None):
    """
    Parse Linux authentication logs.

    Detects:
        - Authentication failures
        - Invalid username attempts
        - Successful authentication

    Returns a list of structured events.
    """

    file_path = Path(file_path)

    if not file_path.is_file():
        raise FileNotFoundError(
            f"Authentication log not found: {file_path}"
        )

    try:
        log_timezone = ZoneInfo(timezone_name) if timezone_name else None
    except ZoneInfoNotFoundError as error:
        raise ValueError(f"Unknown timezone: {timezone_name}") from error

    events = []

    with file_path.open(
        "r",
        encoding="utf-8",
        errors="replace"
    ) as log:

        for line_number, line in enumerate(log, start=1):

            line = line.strip()

            if not line:
                continue

            header = SYSLOG_PATTERN.match(line)

            if not header:
                continue

            fields = header.groupdict()
            message = fields["message"]

            timestamp_text = f'{fields["month"]} {fields["day"]} {fields["time"]}'
            timestamp = None
            if year is not None:
                try:
                    parsed_timestamp = datetime.strptime(f"{year} {timestamp_text}", "%Y %b %d %H:%M:%S")
                    if log_timezone:
                        parsed_timestamp = parsed_timestamp.replace(tzinfo=log_timezone)
                    timestamp = parsed_timestamp.isoformat()
                except ValueError:
                    continue

            event = {
                "timestamp": timestamp,
                "syslog_timestamp": timestamp_text,
                "source": "auth.log",
                "event_type": "authentication_event",
                "hostname": fields["hostname"],
                "process": fields["process"],
                "src_ip": None,
                "src_port": None,
                "username": None,
                "protocol": "SSH",
                "result": "unknown",
                "raw_message": message,
                "line_number": line_number,
                "timestamp_timezone": timezone_name if timestamp is not None and timezone_name else "unknown"
            }

            failed = FAILED_PASSWORD.search(message)
            accepted = ACCEPTED_PASSWORD.search(message)
            invalid = INVALID_USER.search(message)

            if failed:

                event["username"] = failed.group("username")
                event["src_ip"] = failed.group("ip")
                event["src_port"] = int(failed.group("port"))
                event["result"] = "failure"

                if failed.group("invalid_user"):
                    event["event_type"] = "invalid_user"
                else:
                    event["event_type"] = "authentication_failure"

            elif invalid:

                event["event_type"] = "invalid_user"
                event["result"] = "failure"
                event["username"] = invalid.group("username")
                event["src_ip"] = invalid.group("ip")

            elif accepted:

                event["event_type"] = "authentication_success"
                event["result"] = "success"
                event["username"] = accepted.group("username")
                event["src_ip"] = accepted.group("ip")
                event["src_port"] = int(accepted.group("port"))

            else:
                continue

            events.append(event)

    return events
