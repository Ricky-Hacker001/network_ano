import sys
from scapy.all import sniff, wrpcap

# --- CONFIGURATION ---
# ⚠️ Update this with your Wi-Fi interface name
INTERFACE = "your_wifi_interface" 
# Number of packets to capture
PACKET_COUNT = 5000 
# File to save packets to
OUTPUT_FILE = "capture.pcap"
# ---------------------

print(f"Starting packet capture on interface: {INTERFACE}")
print(f"Will capture {PACKET_COUNT} packets...")

# --- ACTION ---
# 
# ==> While this is running, perform your "anomalous" activity.
# ==> For example:
# ==> 1. Open another terminal.
# ==> 2. Run an nmap scan: `nmap -sS <your_computer_ip>`
# ==> 3. Or ping flood: `ping -f <your_router_ip>`
# 
# --- ---------- ---

try:
    # Sniff packets
    packets = sniff(iface=INTERFACE, count=PACKET_COUNT)
    
    # Save captured packets to a file
    wrpcap(OUTPUT_FILE, packets)
    
    print(f"\nCapture complete. {len(packets)} packets saved to '{OUTPUT_FILE}'")

except PermissionError:
    print("\nError: Permission denied. Please run this script as root (with sudo).")
except OSError as e:
    print(f"\nError: {e}. Is the interface name '{INTERFACE}' correct?")
except Exception as e:
    print(f"\nAn error occurred: {e}")
