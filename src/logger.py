"""
logger.py – Console output, CSV export, and PCAP writing helpers.

Three responsibilities:
  1. print_packet()  – pretty-print one parsed packet to stdout
  2. CsvLogger       – open a CSV file, append rows, close cleanly
  3. PcapLogger      – accumulate raw Scapy packets and write a .pcap file
  4. print_summary() – display the statistics banner on exit
"""

import csv
import os
from collections import Counter
from scapy.all import wrpcap


# ── Terminal colours (fall back gracefully if not supported) ──────────────────
COLOUR = {
    "DNS":   "\033[96m",    # cyan
    "TCP":   "\033[92m",    # green
    "UDP":   "\033[93m",    # yellow
    "ICMP":  "\033[95m",    # magenta
    "OTHER": "\033[90m",    # grey
    "RESET": "\033[0m",
}


def _colour(proto: str, text: str) -> str:
    c = COLOUR.get(proto, COLOUR["OTHER"])
    return f"{c}{text}{COLOUR['RESET']}"


# ── Console printer ───────────────────────────────────────────────────────────

def print_packet(parsed: dict) -> None:
    """Print a single parsed packet as a compact, coloured one-liner."""
    proto = parsed.get("protocol", "OTHER")
    ts    = parsed.get("timestamp", "??:??:??")
    src   = parsed.get("src_ip", "?")
    dst   = parsed.get("dst_ip", "?")
    sp    = parsed.get("src_port")
    dp    = parsed.get("dst_port")
    size  = parsed.get("size", 0)
    flags = parsed.get("flags") or ""
    dns   = parsed.get("dns_query") or ""

    # Format src/dst with optional port
    src_str = f"{src}:{sp}" if sp else src
    dst_str = f"{dst}:{dp}" if dp else dst

    extra = ""
    if flags:
        extra += f"  {flags}"
    if dns:
        extra += f"  query={dns}"

    line = f"{ts}  {proto:<5}  {src_str:<25} -> {dst_str:<25}  size={size:<6}{extra}"
    print(_colour(proto, line))


# ── CSV logger ────────────────────────────────────────────────────────────────

FIELDNAMES = [
    "timestamp", "protocol", "src_ip", "src_port",
    "dst_ip", "dst_port", "size", "flags", "dns_query",
]


class CsvLogger:
    def __init__(self, path: str):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self._file   = open(path, "w", newline="", encoding="utf-8")
        self._writer = csv.DictWriter(self._file, fieldnames=FIELDNAMES, extrasaction="ignore")
        self._writer.writeheader()
        print(f"[CSV] Logging to {path}")

    def write(self, parsed: dict) -> None:
        self._writer.writerow(parsed)

    def close(self) -> None:
        self._file.close()


# ── PCAP logger ───────────────────────────────────────────────────────────────

class PcapLogger:
    def __init__(self, path: str):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self._path    = path
        self._packets = []
        print(f"[PCAP] Will save to {path}")

    def write(self, packet) -> None:
        self._packets.append(packet)

    def close(self) -> None:
        if self._packets:
            wrpcap(self._path, self._packets)
            print(f"[PCAP] Saved {len(self._packets)} packets to {self._path}")


# ── Summary ───────────────────────────────────────────────────────────────────

def print_summary(
    proto_counter: Counter,
    ip_counter: Counter,
    total_bytes: int,
    top_n: int = 5,
) -> None:
    print("\n" + "─" * 60)
    print("  SUMMARY")
    print("─" * 60)
    print(f"  Packets by protocol : {dict(proto_counter.most_common())}")
    print(f"  Top {top_n} talkers     : {ip_counter.most_common(top_n)}")
    print(f"  Total bytes         : {total_bytes:,}")
    print("─" * 60)
