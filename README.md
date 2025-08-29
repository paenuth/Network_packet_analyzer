# Network Packet Analyzer

A simple packet sniffer tool for educational purposes. Captures and analyzes IP/TCP/UDP/ICMP traffic.

## Quickstart

Prerequisites:

- Python 3.8+
- Install dependencies from [`requirements.txt`](requirements.txt:1)

```bash
pip install -r requirements.txt
```

Run (Windows - elevated CMD/PowerShell):

```bash
# Basic usage
python network_packet_analyzer.py

# Capture on a specific interface
python network_packet_analyzer.py -i eth0

# Capture only 10 packets
python network_packet_analyzer.py -c 10

# Capture for 30 seconds
python network_packet_analyzer.py -t 30

# Capture with a filter (e.g., only TCP traffic on port 80)
python network_packet_analyzer.py -f "tcp port 80"

# Save output to a file
python network_packet_analyzer.py -o capture.txt

```

## Usage / CLI options

```
-i, --interface    Network interface to capture on (default: all)
-c, --count        Number of packets to capture (default: unlimited)
-t, --timeout      Capture timeout in seconds
-f, --filter       BPF filter string (e.g. "tcp port 80")
-o, --output       File to save capture results
-l, --list-interfaces  List available network interfaces
```

## Features

- **Cross-platform compatibility** with enhanced Windows support
- **Automatic error recovery** from socket and permission issues
- **Real-time packet analysis** with detailed protocol information
- **Flexible filtering** using BPF (Berkeley Packet Filter) syntax
- **Multiple output formats** (console display and file export)
- **Robust error handling** with continuous capture capability

## Troubleshooting

- **Permission denied**: Run with elevated command prompt on Windows.
- **Scapy cache/permission errors**: The script automatically sets SCAPY_TEMP_DIR and XDG_CACHE_HOME to handle Windows permission issues.
- **Socket comparison errors**: On Windows, you may see warnings about socket errors. The tool automatically restarts capture when these occur.
- **Premature capture termination**: The tool now includes automatic recovery from Windows-specific Scapy socket issues and will continue capturing for the full duration.
- **Encoding issues**: The script writes UTF-8 and falls back to ASCII replacement on write errors.
- **Interface selection**: If packet capture fails, ensure the chosen interface is correct. Use:

```bash
python network_packet_analyzer.py -l
```

**Note**: The tool uses continuous capture with automatic restart capability to handle Windows socket issues gracefully.

## Limitations

- Supports IP, TCP, UDP, and ICMP only.
- No TCP stream reassembly or deep packet inspection.
- Payload preview is truncated for large payloads; binary payloads are shown as HEX.
- No GUI; command-line only.

## Security, Privacy & Ethics

- Only capture traffic on networks you own or have explicit permission to monitor.
- Captured data may contain sensitive information; handle saved captures securely and delete when no longer needed.

## Contributing

Contributions welcome. 

## License

Educational use only.