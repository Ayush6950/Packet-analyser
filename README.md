# Network Packet Analyzer
 
A beginner-friendly command-line tool built with Python and Scapy that captures live network traffic and shows who is talking to whom: source/destination IPs, protocol, ports, and packet size. It includes protocol filtering, DNS query logging, CSV/PCAP export, and a traffic summary.
 
> **Legal notice:** Only capture traffic on networks you own or have explicit permission to monitor. Unauthorized packet sniffing is illegal in many places. This project is for learning and education.
 
---
 
## Features
 
- Live packet log with timestamp, protocol, source, destination, ports, and size
- Supports TCP, UDP, ICMP, and DNS (domain names shown for DNS queries)
- Filter by protocol, port, or IP address (BPF capture-level filtering)
- Packet count limit or run until `Ctrl+C`
- Summary on exit: packets per protocol, top talkers, total bytes
- Save logs to CSV and raw packets to `.pcap` (open in Wireshark)
- Read from a saved `.pcap` file, so no admin rights are needed for testing
## Example Output
 
```
12:01:03 DNS   192.168.1.5 -> 8.8.8.8          size=74   query=example.com.
12:01:03 TCP   192.168.1.5:52344 -> 93.184.216.34:443   size=66   [SYN]
12:01:04 ICMP  192.168.1.5 -> 8.8.8.8          size=98
 
--- Summary ---
Packets by protocol: {'TCP': 120, 'UDP': 34, 'ICMP': 4}
Top 5 talkers: [('192.168.1.5', 140), ('8.8.8.8', 12)]
Total bytes: 48213
```
 
*(Add a screenshot here: `![screenshot](docs/screenshot.png)`)*
 
## Concepts Covered
 
IP addressing, TCP, UDP, ICMP, DNS, ports, packet headers, and the TCP 3-way handshake.
 
## Tech Stack
 
- Python 3.9+
- [Scapy](https://scapy.net/)
- Wireshark (for verification)
- Npcap (Windows) or libpcap (Linux/macOS)
---
 
## Installation
 
### 1. Clone the repository
 
```bash
git clone https://github.com/<your-username>/packet-analyzer.git
cd packet-analyzer
```
 
### 2. Install system requirements
 
- **Windows:** Install [Wireshark](https://www.wireshark.org/download.html) (includes Npcap).
- **Linux:** `sudo apt install libpcap-dev`
- **macOS:** libpcap is preinstalled.
### 3. Create a virtual environment and install dependencies
 
```bash
python -m venv venv
 
# Windows
venv\Scripts\activate
 
# Linux / macOS
source venv/bin/activate
 
pip install -r requirements.txt
```
 
`requirements.txt`:
 
```
scapy
```
 
---
 
## Usage
 
Packet capture needs elevated permissions.
 
- **Windows:** run your terminal (or VS Code) as **Administrator**.
- **Linux/macOS:** use the virtual environment's Python with sudo:
```bash
sudo venv/bin/python analyzer.py
```
 
### Examples
 
```bash
# Capture 50 packets
python analyzer.py --count 50
 
# Only TCP traffic on port 443
python analyzer.py --proto tcp --port 443
 
# Only ICMP (ping) traffic
python analyzer.py --proto icmp
 
# Only traffic to or from one IP
python analyzer.py --ip 192.168.1.5
 
# Choose a network interface
python analyzer.py --iface "Wi-Fi"
 
# Save logs
python analyzer.py --count 100 --csv --pcap
 
# Analyze a saved capture (no admin needed)
python analyzer.py --read logs/capture.pcap
```
 
### Command-line Options
 
| Option | Description |
|---|---|
| `--proto {tcp,udp,icmp}` | Filter by protocol |
| `--port PORT` | Filter by port number |
| `--ip IP` | Filter by IP address |
| `--iface NAME` | Network interface to sniff on |
| `--count N` | Stop after N packets (default: run until Ctrl+C) |
| `--csv` | Save packet log to `logs/capture_<timestamp>.csv` |
| `--pcap` | Save raw packets to `logs/capture_<timestamp>.pcap` |
| `--read FILE` | Analyze a `.pcap` file instead of live traffic |
 
> Adjust this table to match the options you actually implemented.
 
To list available interfaces:
 
```bash
python -c "from scapy.all import get_if_list; print(get_if_list())"
```
 
---
 
## Project Structure
 
```
packet-analyzer/
├── analyzer.py      # Entry point: argparse + sniffing
├── parser.py        # Extracts fields from each packet
├── filters.py       # Filter logic
├── logger.py        # CSV / PCAP output
├── requirements.txt
├── logs/            # Generated captures (git-ignored)
└── README.md
```
 
## How It Works
 
1. `sniff()` from Scapy listens on the network interface (optionally with a BPF filter).
2. Each packet is passed to `parse_packet()`, which reads the IP, TCP, UDP, ICMP, and DNS layers.
3. The result is printed live, counted for statistics, and optionally written to CSV and PCAP.
4. On `Ctrl+C` (or when the count is reached), a summary is printed.
## What Happens When You Browse a Website
 
Running this tool while opening a website shows the full sequence:
 
1. **DNS lookup (UDP 53):** your device asks for the IP address of the domain.
2. **TCP handshake:** SYN, SYN-ACK, ACK to port 443.
3. **TLS handshake:** client and server agree on encryption.
4. **Encrypted data transfer:** HTTPS traffic. Only metadata (IPs, ports, sizes) is visible, not the content.
5. **Connection close:** FIN/ACK packets.
## Testing
 
Generate known traffic and compare with Wireshark:
 
| Command | Expected result |
|---|---|
| `ping 8.8.8.8` | ICMP packets to 8.8.8.8 |
| `nslookup example.com` | UDP port 53 with a DNS query |
| `curl http://example.com` | TCP port 80 |
| Open any HTTPS site | TCP port 443 |
 
If your tool and Wireshark show different results, check the parser.
 
## Troubleshooting
 
| Problem | Fix |
|---|---|
| Permission error | Run as Administrator (Windows) or with `sudo venv/bin/python` (Linux/macOS) |
| No packets shown | Choose the correct interface with `--iface` |
| `No module named scapy` under sudo | Use the venv's Python path, not the system `python` |
| Interface errors on Windows | Make sure Npcap is installed |
 
## Limitations
 
- HTTPS content is encrypted, so only domains (via DNS) and metadata are visible.
- IPv6 support is limited or not yet implemented.
- Not designed for high-speed or production network monitoring.
## Roadmap
 
- [ ] IPv6 support
- [ ] Port scan detection
- [ ] Live terminal dashboard with `rich`
- [ ] Web dashboard (Flask/Streamlit)
- [ ] Protocol distribution charts with matplotlib
## Contributing
 
Issues and pull requests are welcome. Please open an issue first to discuss major changes.
 
## License
 
This project is licensed under the MIT License. See the `LICENSE` file for details.
 
## Acknowledgments
 
- [Scapy](https://scapy.net/)
- [Wireshark](https://www.wireshark.org/)
 
