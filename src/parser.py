"""
parser.py – Extract meaningful fields from a raw Scapy packet.

Returns a dict with these keys (all optional / None if not present):
  timestamp, protocol, src_ip, dst_ip, src_port, dst_port, size,
  flags, dns_query
"""

from datetime import datetime
from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR


def parse_packet(packet) -> dict | None:
    """
    Parse a single Scapy packet into a plain dict.
    Returns None if the packet has no IP layer (e.g. ARP, raw Ethernet).
    """

    # We only care about IP packets
    if not packet.haslayer(IP):
        return None

    ip = packet[IP]

    result = {
        "timestamp": datetime.fromtimestamp(float(packet.time)).strftime("%H:%M:%S"),
        "protocol": "OTHER",
        "src_ip": ip.src,
        "dst_ip": ip.dst,
        "src_port": None,
        "dst_port": None,
        "size": len(packet),
        "flags": None,
        "dns_query": None,
    }

    # ── TCP ──────────────────────────────────────────────────────────────────
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        result["protocol"] = "TCP"
        result["src_port"] = tcp.sport
        result["dst_port"] = tcp.dport

        # Decode TCP flags into a human-readable string like "[SYN]", "[ACK]", …
        flag_map = {
            "F": "FIN",
            "S": "SYN",
            "R": "RST",
            "P": "PSH",
            "A": "ACK",
            "U": "URG",
            "E": "ECE",
            "C": "CWR",
        }
        flags_str = tcp.flags  # e.g.  "SA" for SYN-ACK
        active = [flag_map[f] for f in str(flags_str) if f in flag_map]
        if active:
            result["flags"] = "[" + "|".join(active) + "]"

    # ── UDP / DNS ─────────────────────────────────────────────────────────────
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        result["src_port"] = udp.sport
        result["dst_port"] = udp.dport

        if packet.haslayer(DNS) and packet.haslayer(DNSQR):
            result["protocol"] = "DNS"
            result["dns_query"] = packet[DNSQR].qname.decode(errors="replace")
        else:
            result["protocol"] = "UDP"

    # ── ICMP ──────────────────────────────────────────────────────────────────
    elif packet.haslayer(ICMP):
        result["protocol"] = "ICMP"

    return result
