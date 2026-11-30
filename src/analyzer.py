"""
analyzer.py – Entry point for the Network Packet Analyzer.

Usage (requires root/admin for live capture):
  sudo venv/bin/python src/analyzer.py [options]

Run from the project root or the src/ directory.
"""

import argparse
import os
import sys
import time
from collections import Counter

# Allow running directly from src/ or from the project root
sys.path.insert(0, os.path.dirname(__file__))

from scapy.all import sniff, rdpcap

from parser  import parse_packet
from filters import build_bpf_filter, matches_ip_filter
from logger  import CsvLogger, PcapLogger, print_packet, print_summary


# ── Shared state (populated by the per-packet callback) ──────────────────────

proto_counter: Counter = Counter()
ip_counter:    Counter = Counter()
total_bytes:   int     = 0
csv_logger:    CsvLogger  | None = None
pcap_logger:   PcapLogger | None = None


# ── Per-packet callback ───────────────────────────────────────────────────────

def handle_packet(packet, ip_filter: str | None = None) -> None:
    global total_bytes

    parsed = parse_packet(packet)
    if parsed is None:
        return                                      # skip non-IP packets

    # Post-capture IP filter (useful in --read mode)
    if not matches_ip_filter(parsed, ip_filter):
        return

    # Update statistics
    proto_counter[parsed["protocol"]] += 1
    total_bytes += parsed["size"]
    # Count both sender and receiver as "talkers"
    ip_counter[parsed["src_ip"]] += 1
    ip_counter[parsed["dst_ip"]] += 1

    # Print to terminal
    print_packet(parsed)

    # Optional CSV row
    if csv_logger:
        csv_logger.write(parsed)

    # Optional raw packet accumulation
    if pcap_logger:
        pcap_logger.write(packet)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _make_log_path(ext: str) -> str:
    """Return logs/capture_<unix_ts>.<ext> relative to the project root."""
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    logs_dir     = os.path.join(project_root, "logs")
    os.makedirs(logs_dir, exist_ok=True)
    return os.path.join(logs_dir, f"capture_{int(time.time())}.{ext}")


# ── CLI ───────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Network Packet Analyzer – built with Python + Scapy",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo venv/bin/python src/analyzer.py --count 50
  sudo venv/bin/python src/analyzer.py --proto tcp --port 443
  sudo venv/bin/python src/analyzer.py --proto icmp
  sudo venv/bin/python src/analyzer.py --ip 192.168.1.5
  sudo venv/bin/python src/analyzer.py --iface eth0 --count 100 --csv --pcap
       venv/bin/python src/analyzer.py --read logs/capture.pcap
""",
    )
    p.add_argument("--proto",  choices=["tcp", "udp", "icmp"], metavar="PROTO",
                   help="Filter by protocol: tcp, udp, or icmp")
    p.add_argument("--port",   type=int,  metavar="PORT",
                   help="Filter by port number (TCP or UDP)")
    p.add_argument("--ip",     metavar="IP",
                   help="Filter by IP address (source or destination)")
    p.add_argument("--iface",  metavar="IFACE",
                   help="Network interface to sniff on (e.g. eth0, Wi-Fi)")
    p.add_argument("--count",  type=int,  default=0,  metavar="N",
                   help="Stop after N packets (default: run until Ctrl+C)")
    p.add_argument("--csv",    action="store_true",
                   help="Save packet log to logs/capture_<ts>.csv")
    p.add_argument("--pcap",   action="store_true",
                   help="Save raw packets to logs/capture_<ts>.pcap")
    p.add_argument("--read",   metavar="FILE",
                   help="Analyze a saved .pcap file instead of live traffic")
    return p


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    global csv_logger, pcap_logger

    args = build_parser().parse_args()

    # Initialise optional loggers
    if args.csv:
        csv_logger = CsvLogger(_make_log_path("csv"))
    if args.pcap and not args.read:          # pcap save only makes sense for live capture
        pcap_logger = PcapLogger(_make_log_path("pcap"))

    # Build the BPF expression (empty string = no filter)
    bpf = build_bpf_filter(args.proto, args.port, args.ip)
    if bpf:
        print(f"[*] BPF filter: {bpf!r}")

    # Wrapper so we can pass ip_filter through Scapy's callback signature
    def callback(pkt):
        handle_packet(pkt, ip_filter=args.ip)

    print("[*] Starting capture … press Ctrl+C to stop.\n")

    try:
        if args.read:
            # ── Offline mode: read a saved pcap ──────────────────────────────
            print(f"[*] Reading from {args.read}")
            packets = rdpcap(args.read)
            for pkt in packets:
                callback(pkt)
        else:
            # ── Live capture mode ─────────────────────────────────────────────
            sniff(
                iface   = args.iface or None,
                filter  = bpf        or None,
                prn     = callback,
                count   = args.count,          # 0 = unlimited
                store   = False,               # don't keep packets in RAM
            )
    except KeyboardInterrupt:
        pass                                   # Ctrl+C is a normal exit
    except PermissionError:
        print("\n[!] Permission denied – run with sudo or as Administrator.")
        sys.exit(1)
    finally:
        # Close loggers and print summary regardless of how we exited
        if csv_logger:
            csv_logger.close()
        if pcap_logger:
            pcap_logger.close()

        print_summary(proto_counter, ip_counter, total_bytes)


if __name__ == "__main__":
    main()
