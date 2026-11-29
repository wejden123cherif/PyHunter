
from datetime import datetime, timezone
from scapy.all import PcapReader, IP, IPv6, TCP, UDP, DNS, DNSQR


def read_pcap(file_path):
    """
    Read a PCAP/PCAPNG file and extract structured
    network events using Scapy.

    Returns:
        list: Extracted network events.
    """

    events = []

    try:
        with PcapReader(file_path) as packets:

            for packet_number, packet in enumerate(packets, start=1):

                # Extract timestamp
                timestamp = datetime.fromtimestamp(
                    float(packet.time),
                    tz=timezone.utc
                ).isoformat()

                # Identify IP addresses
                src_ip = None
                dst_ip = None

                if IP in packet:
                    src_ip = packet[IP].src
                    dst_ip = packet[IP].dst

                elif IPv6 in packet:
                    src_ip = packet[IPv6].src
                    dst_ip = packet[IPv6].dst

                # Ignore packets without an IP layer
                if not src_ip:
                    continue

                # Extract protocol and ports
                protocol = "OTHER"
                src_port = None
                dst_port = None
                tcp_flags = None

                if TCP in packet:
                    protocol = "TCP"
                    src_port = int(packet[TCP].sport)
                    dst_port = int(packet[TCP].dport)
                    tcp_flags = str(packet[TCP].flags)

                elif UDP in packet:
                    protocol = "UDP"
                    src_port = int(packet[UDP].sport)
                    dst_port = int(packet[UDP].dport)

                # Extract DNS query
                dns_query = None

                if DNS in packet and DNSQR in packet:
                    query_bytes = packet[DNSQR].qname

                    if isinstance(query_bytes, bytes):
                        dns_query = query_bytes.decode(
                            "utf-8",
                            errors="replace"
                        ).rstrip(".")

                event = {
                    "packet_number": packet_number,
                    "timestamp": timestamp,
                    "source": "pcap",
                    "event_type": "network_traffic",
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "tcp_flags": tcp_flags,
                    "dns_query": dns_query
                }

                events.append(event)

    except FileNotFoundError:
        raise FileNotFoundError(
            f"PCAP file not found: {file_path}"
        )

    except Exception as error:
        raise RuntimeError(
            f"Error reading PCAP file: {error}"
        ) from error

    return events
