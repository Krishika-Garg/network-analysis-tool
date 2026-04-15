from scapy.all import *
import os
from collections import defaultdict

# =========================================================
# 📁 LOG FILE SETUP
# =========================================================
LOG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "traffic_log.txt")

# Clear old logs each run
open(LOG_FILE, "w").close()


# =========================================================
# 📊 STATS
# =========================================================
stats = {
    "TCP": 0,
    "UDP": 0,
    "DNS": 0,
    "HTTP": 0
}

captured = 0

# =========================================================
# 📊 TOP IP TRACKER (NEW FEATURE 🚀)
# =========================================================
ip_counter = defaultdict(int)


# =========================================================
# 🧾 USER INPUT
# =========================================================
print("\n=== Network Traffic Analyzer ===\n")

print("Choose mode:")
print("1. TCP")
print("2. UDP")
print("3. DNS")
print("4. ALL")

choice = input("\nEnter choice (1-4): ")

if choice == "1":
    MODE = "tcp"
elif choice == "2":
    MODE = "udp"
elif choice == "3":
    MODE = "dns"
elif choice == "4":
    MODE = "all"
else:
    MODE = "all"

packet_limit = input("\nEnter packet limit: ")

try:
    packet_limit = int(packet_limit)
except:
    packet_limit = 20


# =========================================================
# 📌 INFO
# =========================================================
print(f"\n[INFO] Mode: {MODE}")
print(f"[INFO] Limit: {packet_limit}")
print(f"[INFO] Log file: {LOG_FILE}\n")


# =========================================================
# 🧾 LOG FUNCTION
# =========================================================
def log(line):
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")


# =========================================================
# 📡 PACKET HANDLER
# =========================================================
def process_packet(packet):
    global captured

    captured += 1
    print(f"\r[INFO] Captured: {captured}/{packet_limit}", end="")

    # =====================================================
    # IP TRACKING (NEW FEATURE 🚀)
    # =====================================================
    if packet.haslayer(IP):
        ip = packet[IP]
        ip_counter[ip.src] += 1
        ip_counter[ip.dst] += 1

    # =====================================================
    # TCP
    # =====================================================
    if packet.haslayer(TCP) and packet.haslayer(IP):
        ip = packet[IP]
        tcp = packet[TCP]

        stats["TCP"] += 1

        line = f"[TCP] {ip.src}:{tcp.sport} -> {ip.dst}:{tcp.dport}"
        print("\n" + line)
        log(line)

        # HTTP detection
        if tcp.sport == 80 or tcp.dport == 80:
            stats["HTTP"] += 1
            http = f"[HTTP] {ip.src}:{tcp.sport} -> {ip.dst}:{tcp.dport}"
            print(http)
            log(http)

        # HTTP raw detection
        if packet.haslayer(Raw):
            payload = packet[Raw].load
            if b"HTTP" in payload:
                http_raw = f"[HTTP-RAW] {ip.src}:{tcp.sport} -> {ip.dst}:{tcp.dport}"
                print(http_raw)
                log(http_raw)

    # =====================================================
    # UDP
    # =====================================================
    if packet.haslayer(UDP) and packet.haslayer(IP):
        ip = packet[IP]
        udp = packet[UDP]

        stats["UDP"] += 1

        line = f"[UDP] {ip.src}:{udp.sport} -> {ip.dst}:{udp.dport}"
        print("\n" + line)
        log(line)

    # =====================================================
    # DNS
    # =====================================================
    if packet.haslayer(DNS) and packet.haslayer(IP):
        ip = packet[IP]

        stats["DNS"] += 1

        if packet.haslayer(DNSQR):
            query = packet[DNSQR].qname.decode(errors="ignore")
            line = f"[DNS QUERY] {ip.src} -> {query}"
            print("\n" + line)
            log(line)


# =========================================================
# 🚀 START CAPTURE
# =========================================================
sniff(
    filter="ip",
    prn=process_packet,
    store=False,
    count=packet_limit
)


# =========================================================
# 📊 FINAL SUMMARY
# =========================================================
print("\n\n=== FINAL SUMMARY ===")
print(f"TCP: {stats['TCP']}")
print(f"UDP: {stats['UDP']}")
print(f"DNS: {stats['DNS']}")
print(f"HTTP: {stats['HTTP']}")
print(f"\nLog saved at: {LOG_FILE}")


# =========================================================
# 🚀 TOP 3 ACTIVE IPs (NEW FEATURE)
# =========================================================
print("\n\n=== TOP 3 ACTIVE IPs ===")

sorted_ips = sorted(ip_counter.items(), key=lambda x: x[1], reverse=True)

for i, (ip, count) in enumerate(sorted_ips[:3], 1):
    print(f"{i}. {ip} -> {count} packets")
