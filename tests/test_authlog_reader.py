
from pyhunter.ingestion.authlog_reader import read_authlog


def test_read_authlog():
    events = read_authlog(
        "data/samples/auth.log",
        year=2026
    )

    assert len(events) == 5

    assert events[0]["username"] == "root"
    assert events[0]["src_ip"] == "192.168.1.20"
    assert events[0]["result"] == "failure"
    assert events[0]["event_type"] == "authentication_failure"

    assert events[1]["event_type"] == "authentication_failure"
    assert events[2]["event_type"] == "authentication_failure"

    # Invalid username attempt
    assert events[3]["event_type"] == "invalid_user"
    assert events[3]["username"] == "test"
    assert events[3]["result"] == "failure"

    # Successful authentication
    assert events[4]["username"] == "user"
    assert events[4]["result"] == "success"
    assert events[4]["event_type"] == "authentication_success"


def test_invalid_user():
    events = read_authlog(
        "data/samples/auth.log",
        year=2026
    )

    invalid_events = [
        event for event in events
        if event["event_type"] == "invalid_user"
    ]

    assert len(invalid_events) == 1
    assert invalid_events[0]["username"] == "test"
    assert invalid_events[0]["src_ip"] == "192.168.1.20"
