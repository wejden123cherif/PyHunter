
from pathlib import Path
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, wrpcap

from pyhunter.ingestion.pcap_reader import read_pcap


def test_read_pcap(tmp_path):
    pcap_file = tmp_path / "test.pcap"

    packets = [
        Ether() / IP(
            src="192.168.1.20",
            dst="192.168.1.10"
        ) / TCP(sport=50000, dport=22),

        Ether() / IP(
            src="192.168.1.20",
            dst="192.168.1.10"
        ) / UDP(sport=50001, dport=53) /
        DNS(
            rd=1,
            qd=DNSQR(qname="example.com")
        )
    ]

    wrpcap(str(pcap_file), packets)

    events = read_pcap(str(pcap_file))

    assert len(events) == 2

    assert events[0]["src_ip"] == "192.168.1.20"
    assert events[0]["dst_ip"] == "192.168.1.10"
    assert events[0]["protocol"] == "TCP"
    assert events[0]["dst_port"] == 22
    assert events[0]["packet_number"] == 1

    assert events[1]["protocol"] == "UDP"
    assert events[1]["dst_port"] == 53
    assert events[1]["dns_query"] == "example.com"
    assert events[1]["packet_number"] == 2


def test_missing_pcap():
    import pytest

    with pytest.raises(FileNotFoundError):
        read_pcap("does_not_exist.pcap")
