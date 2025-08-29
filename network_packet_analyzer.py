"""
Network Packet Analyzer - A simple packet sniffer for educ purposes
This tool captures network packets and displays relevant information
such as IP addresses, protocols, and payload data.

~Paenuth
"""

import argparse
import time
import platform
import os
import tempfile
from datetime import datetime

# Windows-specific pre-import fixes: set Scapy temp dir and XDG cache before
# importing scapy to avoid permission errors
if platform.system() == "Windows":
    temp_cache = os.path.join(tempfile.gettempdir(), "scapy_cache")
    # direct Scapy cache to a dedicated temp folder and ensure XDG_CACHE_HOME
    # points to a writable location
    os.environ["SCAPY_TEMP_DIR"] = temp_cache
    os.environ["XDG_CACHE_HOME"] = tempfile.gettempdir()
    try:
        os.makedirs(temp_cache, exist_ok=True)
    except Exception:
        # If we cannot create the cache dir, proceed and let Scapy raise a
        # meaningful error
        pass
    try:
        import scapy.arch.windows as scapy_windows
        scapy_windows.fixes()
    except Exception:
        # best-effort; proceed to import scapy and handle errors later
        pass

# Import Scapy and retry once if a PermissionError occurs during its internal
# cache access
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, conf
except PermissionError:
    try:
        temp_cache = os.path.join(tempfile.gettempdir(), "scapy_cache")
        os.environ["SCAPY_TEMP_DIR"] = temp_cache
        os.environ["XDG_CACHE_HOME"] = tempfile.gettempdir()
        os.makedirs(temp_cache, exist_ok=True)
    except Exception:
        pass
    # Second attempt (let exception propagate if it still fails)
    from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, conf

# On Windows, prefer pcap (L2) sockets
if platform.system() == "Windows":
    conf.use_pcap = True


class PacketAnalyzer:
    def __init__(self, interface=None, count=None, timeout=None,
                 filter_str=None, output_file=None):
        """Initialize the packet analyzer with capture parameters"""
        self.interface = interface
        self.count = count
        self.timeout = timeout
        self.filter_str = filter_str
        self.output_file = output_file
        self.packets_captured = 0
        self.start_time = None
        self.protocols = {1: "ICMP", 6: "TCP", 17: "UDP"}

    def packet_callback(self, packet):
        """Process each captured packet"""
        try:
            self.packets_captured += 1

            # Get timestamp - handle potential time attribute errors
            try:
                timestamp = datetime.fromtimestamp(packet.time).strftime(
                    "%Y-%m-%d %H:%M:%S.%f"
                )
            except (AttributeError, OSError, ValueError):
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")

            # Initialize packet info dictionary
            packet_info = {
                "timestamp": timestamp,
                "src_ip": "",
                "dst_ip": "",
                "protocol": "",
                "length": len(packet) if packet else 0,
                "src_port": "",
                "dst_port": "",
                "flags": "",
                "payload": "",
            }
        except Exception as e:
            print(f"Error in packet callback initialization: {e}")
            return

        # Extract IP layer info if present
        if IP in packet:
            packet_info["src_ip"] = packet[IP].src
            packet_info["dst_ip"] = packet[IP].dst
            proto_num = packet[IP].proto
            packet_info["protocol"] = self.protocols.get(
                proto_num, f"Unknown ({proto_num})"
            )

            # Extract TCP specific info
            if TCP in packet:
                packet_info["src_port"] = packet[TCP].sport
                packet_info["dst_port"] = packet[TCP].dport
                packet_info["protocol"] = "TCP"  # Ensure correct protocol display

                # Get TCP flags
                flags = []
                try:
                    if packet[TCP].flags.S:
                        flags.append("SYN")
                    if packet[TCP].flags.A:
                        flags.append("ACK")
                    if packet[TCP].flags.F:
                        flags.append("FIN")
                    if packet[TCP].flags.R:
                        flags.append("RST")
                    if packet[TCP].flags.P:
                        flags.append("PSH")
                    if packet[TCP].flags.U:
                        flags.append("URG")
                except AttributeError:
                    # Fallback for flag parsing issues
                    flags.append(f"Flags: {packet[TCP].flags}")
                packet_info["flags"] = ", ".join(flags)

            # Extract UDP specific info
            elif UDP in packet:
                packet_info["src_port"] = packet[UDP].sport
                packet_info["dst_port"] = packet[UDP].dport
                packet_info["protocol"] = "UDP"  # Ensure correct protocol display

            # Extract ICMP info
            elif ICMP in packet:
                packet_info["protocol"] = "ICMP"  # Ensure correct protocol display
                packet_info["icmp_type"] = packet[ICMP].type
                packet_info["icmp_code"] = packet[ICMP].code

            # Extract payload data if present
            if Raw in packet:
                raw_data = packet[Raw].load
                # Try to decode as ASCII but fall back to hex if it contains
                # non-printable chars
                try:
                    payload = raw_data.decode("ascii", errors="strict")
                    packet_info["payload"] = (
                        payload[:100] + "..." if len(payload) > 100 else payload
                    )
                except UnicodeDecodeError:
                    payload_hex = raw_data.hex()
                    packet_info["payload"] = (
                        f"HEX: {payload_hex[:100]}..."
                        if len(payload_hex) > 100
                        else payload_hex
                    )

        try:
            self.display_packet(packet_info)

            # Save to file if specified
            if self.output_file:
                try:
                    # Write using UTF-8 to avoid encoding issues on Windows
                    with open(self.output_file, "a", encoding="utf-8") as f:
                        f.write(self.format_packet_for_output(packet_info) + "\n")
                except (UnicodeEncodeError, OSError):
                    # Fallback: replace problematic characters and write safely
                    safe_output = self.format_packet_for_output(packet_info)
                    safe_output = safe_output.replace("→", "->")
                    safe_output = safe_output.encode("ascii", errors="replace").decode(
                        "ascii"
                    )
                    with open(
                        self.output_file, "a", encoding="utf-8", errors="ignore"
                    ) as f:
                        f.write(safe_output + "\n")
        except Exception as e:
            print(f"Error processing packet #{self.packets_captured}: {e}")

    def format_packet_for_output(self, packet_info):
        """Format packet info as a string for file output"""
        # Use ASCII-friendly arrow to avoid encoding problems in output files
        output = f"[{packet_info['timestamp']}] "
        output += f"{packet_info['src_ip']}"

        if packet_info["src_port"]:
            output += f":{packet_info['src_port']}"

        output += f" -> {packet_info['dst_ip']}"

        if packet_info["dst_port"]:
            output += f":{packet_info['dst_port']}"

        output += f" {packet_info['protocol']}"

        if packet_info["flags"]:
            output += f" Flags: {packet_info['flags']}"

        output += f" Length: {packet_info['length']} bytes"

        if packet_info["payload"]:
            output += f"\nPayload: {packet_info['payload']}"

        return output

    def display_packet(self, packet_info):
        """Display packet information to the user"""
        print("=" * 80)
        print(f"Packet #{self.packets_captured} [{packet_info['timestamp']}]")
        print(f"Source IP: {packet_info['src_ip']}")
        if packet_info["src_port"]:
            print(f"Source Port: {packet_info['src_port']}")
        print(f"Destination IP: {packet_info['dst_ip']}")
        if packet_info["dst_port"]:
            print(f"Destination Port: {packet_info['dst_port']}")
        print(f"Protocol: {packet_info['protocol']}")
        if packet_info["flags"]:
            print(f"TCP Flags: {packet_info['flags']}")
        print(f"Packet Length: {packet_info['length']} bytes")

        if packet_info["payload"]:
            print("\nPayload Preview:")
            print("-" * 40)
            print(packet_info["payload"])
            print("-" * 40)
        print()

    def start_capture(self):
        """Begin packet capture with specified parameters"""
        print(f"\n{'=' * 30} Network Packet Analyzer {'=' * 30}")
        if not self.interface:
            print("Starting capture on any interface")
        else:
            print(f"Starting capture on interface {self.interface}")
        if self.filter_str:
            print(f"Filter: {self.filter_str}")
        if not self.count:
            print("Capturing indefinitely")
        else:
            print(f"Capturing {self.count} packets")
        if self.timeout:
            print(f"Timeout: {self.timeout} seconds")
        print(
            f"Output file: {'None' if not self.output_file else self.output_file}"
        )
        print("=" * 80)
        print("\n[Press Ctrl+C to stop capture]\n")
        self.start_time = time.time()

        # Implement continuous capture with restart on socket errors
        capture_start_time = time.time()
        effective_timeout = self.timeout if self.timeout else float('inf')
        
        while (time.time() - capture_start_time) < effective_timeout:
            remaining_time = effective_timeout - (time.time() - capture_start_time)
            if self.timeout and remaining_time <= 0:
                break
                
            try:
                # Calculate dynamic timeout for this iteration
                iteration_timeout = min(remaining_time, 10) if self.timeout else 10
                
                # For Windows, try different socket approaches
                if platform.system() == "Windows":
                    # Reset socket configuration each time
                    conf.use_pcap = True
                    # Clear any cached interfaces
                    try:
                        conf.ifaces.reload()
                    except:
                        pass
                
                print(f"Starting capture iteration (remaining time: {remaining_time:.1f}s)" if self.timeout else "Starting capture iteration...")
                
                # Start packet capture with shorter timeout to handle errors gracefully
                sniff(
                    iface=self.interface,
                    prn=self.packet_callback,
                    filter=self.filter_str,
                    count=self.count,
                    timeout=iteration_timeout,
                    store=0,  # Don't store packets in memory
                    stop_filter=None,
                )
                
                # If we have a count limit and reached it, break
                if self.count and self.packets_captured >= self.count:
                    break
                    
            except KeyboardInterrupt:
                print("\nCapture stopped by user.")
                break
                
            except (TypeError, AttributeError, OSError) as e:
                error_msg = str(e).lower()
                if ("'<' not supported between" in error_msg or
                    "nonetype" in error_msg or
                    "comparison" in error_msg or
                    "socket" in error_msg):
                    
                    print(f"\nSocket error detected: {str(e)}")
                    print("Restarting capture to handle Windows socket issue...")
                    
                    # Small delay before restart
                    time.sleep(0.5)
                    continue
                else:
                    print(f"\nUnexpected error during packet capture: {str(e)}")
                    print("Note: You may need to run this program with admin privileges.")
                    break
                    
            except PermissionError as e:
                print(f"\nPermission error: {str(e)}")
                print("Please run this program as Administrator on Windows.")
                break
                
            except Exception as e:
                print(f"\nUnexpected error during packet capture: {str(e)}")
                print("Restarting capture...")
                time.sleep(1)
                continue
        # Always show summary after capture attempts
        self.show_summary()

    def show_summary(self):
        """Display summary of the capture session"""
        duration = time.time() - self.start_time

        print("\n" + "=" * 30 + " Capture Summary " + "=" * 30)
        print(f"Packets captured: {self.packets_captured}")
        print(f"Duration: {duration:.2f} seconds")
        if self.packets_captured > 0:
            print(
                f"Average rate: {self.packets_captured / duration:.2f} "
                "packets/second"
            )
        if self.output_file:
            print(f"Results saved to: {self.output_file}")
        print("=" * 80)


def list_interfaces():
    """List available network interfaces"""
    # Use scapy public API functions which are stable across versions
    from scapy.all import get_if_list, conf
    try:
        # Optional Windows helper (may not exist on all scapy installs)
        from scapy.arch.windows import get_windows_if_list as _get_windows_if_list
    except Exception:
        _get_windows_if_list = None

    print("\nAvailable Network Interfaces:")
    print("=" * 80)

    if platform.system() == "Windows":
        if _get_windows_if_list:
            try:
                interfaces = _get_windows_if_list()
                for i, interface in enumerate(interfaces):
                    tmp_netbios = interface.get("netbiosname", "Unknown")
                    name = interface.get("name", tmp_netbios)
                    description = interface.get("description", "")
                    print(f"{i+1}. {name} - {description}")
            except Exception:
                # Fallback to conf.ifaces
                for i, iface in enumerate(conf.ifaces):
                    try:
                        print(f"{i+1}. {iface.name}")
                    except Exception:
                        print(f"{i+1}. {repr(iface)}")
        else:
            for i, iface in enumerate(conf.ifaces):
                try:
                    print(f"{i+1}. {iface.name}")
                except Exception:
                    print(f"{i+1}. {repr(iface)}")
    else:
        # Linux/Mac interface listing
        interfaces = get_if_list()
        for i, iface in enumerate(interfaces):
            print(f"{i+1}. {iface}")

    print("=" * 80)
    print("Use the interface name with the -i option when running the analyzer.")
    print("Example: python network_packet_analyzer.py -i eth0")
    print("=" * 80)


def main():
    """Parse command line arguments and start the packet analyzer"""
    parser = argparse.ArgumentParser(description="Network Packet Analyzer")
    parser.add_argument("-i", "--interface", help="Network interface to capture on")
    parser.add_argument(
        "-c", "--count", type=int, help="Number of packets to capture"
    )
    parser.add_argument(
        "-t", "--timeout", type=int, help="Capture timeout in seconds"
    )
    parser.add_argument(
        "-f",
        "--filter",
        dest="filter_str",
        help='BPF filter string (e.g. "tcp port 80")',
    )
    parser.add_argument(
        "-o", "--output", dest="output_file", help="File to save capture results"
    )
    parser.add_argument(
        "-l",
        "--list-interfaces",
        action="store_true",
        help="List available network interfaces",
    )
    args = parser.parse_args()

    # List interfaces if requested
    if args.list_interfaces:
        list_interfaces()
        return

    # Create and start the packet analyzer
    analyzer = PacketAnalyzer(
        interface=args.interface,
        count=args.count,
        timeout=args.timeout,
        filter_str=args.filter_str,
        output_file=args.output_file,
    )
    analyzer.start_capture()


if __name__ == "__main__":
    # Check if user is running as root (required for raw packet capture)
    import os as _os

    if _os.name != "nt" and _os.geteuid() != 0:
        print("Warning: This program may need root privileges to capture packets.")
        print("Try running with sudo.")

    main()
