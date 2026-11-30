"""
filters.py – Build a BPF filter string from CLI arguments and apply
             post-capture IP-level filtering.

BPF filters run inside the kernel / libpcap, so they are very efficient.
The optional IP filter is applied in Python for cases where BPF cannot
easily express them (e.g. "either source OR destination equals X").
"""


def build_bpf_filter(proto: str | None, port: int | None, ip: str | None) -> str:
    """
    Combine protocol, port, and IP into a single BPF expression string.

    Examples
    --------
    build_bpf_filter("tcp", 443, None)       -> "tcp and port 443"
    build_bpf_filter(None,  53,  None)       -> "port 53"
    build_bpf_filter("udp", None, "1.2.3.4") -> "udp and host 1.2.3.4"
    build_bpf_filter(None,  None, None)      -> ""   (no filter = capture all)
    """
    parts: list[str] = []

    if proto:
        parts.append(proto.lower())          # e.g. "tcp", "udp", "icmp"

    if port:
        parts.append(f"port {port}")

    if ip:
        parts.append(f"host {ip}")

    return " and ".join(parts)              # empty string = capture everything


def matches_ip_filter(parsed: dict, ip: str | None) -> bool:
    """
    Return True if the parsed packet dict should be displayed.

    When ip is None every packet passes.  When an ip is specified the packet
    passes only when src_ip OR dst_ip equals the requested address.

    Note: BPF already does this at the capture level, so this function is a
    safety net for --read mode (reading a pcap that was captured without a
    filter) or for future IPv6 support.
    """
    if ip is None:
        return True
    return parsed.get("src_ip") == ip or parsed.get("dst_ip") == ip
