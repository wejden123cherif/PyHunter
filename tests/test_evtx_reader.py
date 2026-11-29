
import pytest

from pyhunter.ingestion.evtx_reader import read_evtx


def test_read_evtx():
    events = read_evtx(
        "data/samples/Security.evtx"
    )

    assert isinstance(events, list)

    for event in events:
        assert event["event_id"] == 4625
        assert event["event_type"] == "authentication_failure"
        assert "username" in event
        assert "src_ip" in event
        assert "logon_type" in event
        assert "record_id" in event


def test_missing_evtx():
    with pytest.raises(FileNotFoundError):
        read_evtx("missing.evtx")
