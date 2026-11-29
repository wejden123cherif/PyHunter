
from scapy.all import (
    Ether, IP, TCP, UDP, DNS, DNSQR, wrpcap
)

from pathlib import Path

output = Path("data/samples/sample.pcap")
output.parent.mkdir(parents=True, exist_ok=True)

packets = []

# Simulated TCP connections to different ports
ports = [22, 23, 25, 53, 80, 110, 443, 445, 3306, 8080]

for index, port in enumerate(ports):

    packet = (
        Ether() /
        IP(
            src="192.168.1.20",
            dst="192.168.1.10"
        ) /
        TCP(
            sport=50000 + index,
            dport=port,
            flags="S"
        )
    )

    packets.append(packet)


# Simulated DNS query
dns_packet = (
    Ether() /
    IP(
        src="192.168.1.30",
        dst="8.8.8.8"
    ) /
    UDP(
        sport=53000,
        dport=53
    ) /
    DNS(
        rd=1,
        qd=DNSQR(qname="example.com")
    )
)

packets.append(dns_packet)

wrpcap(str(output), packets)

print(f"Generated {len(packets)} packets")
print(f"Saved to: {output}")
