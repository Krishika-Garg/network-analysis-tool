# Network Traffic Classification & Monitoring Tool

## Overview

This project is a CLI-based network traffic analysis tool built using Python. It captures live network packets and classifies them into protocols such as TCP, UDP, DNS, and HTTP. The tool provides real-time insights into network behavior and generates summary statistics to support basic network monitoring and debugging.

---

## Tech Stack

- Python 3  
- Scapy  
- Kali Linux (for packet capture with root privileges)

---

## Features

- 📡 Capture live network packets  
- 🔍 Classify traffic into TCP, UDP, DNS, and HTTP  
- 📊 Generate summary statistics of captured traffic  
- 📈 Identify top active IP addresses  
- 📝 Log captured traffic to a file  
- 🧪 Supports multiple modes (TCP / UDP / DNS / ALL)  

---

## Project Structure

```
network-analysis-tool/
│── main.py
│── traffic_log.txt
│── README.md
```

---

## How to Run

1. Clone the repository  
2. Navigate to project directory  
3. Install dependencies:

```bash
pip install scapy
```

4. Run the tool (requires root privileges):

```bash
sudo -E python main.py
```

---

## Usage

### Step 1: Choose Mode

```
1. TCP
2. UDP
3. DNS
4. ALL
```

### Step 2: Enter Packet Limit

Specify how many packets you want to capture.

---

## 📊 Sample Output

```
=== Network Traffic Analyzer ===

[INFO] Mode: all
[INFO] Limit: 20

[UDP] 10.0.2.15:60115 -> 10.0.2.3:53
[DNS QUERY] 10.0.2.15 -> www.google.com.

...

=== FINAL SUMMARY ===
TCP: 0
UDP: 20
DNS: 4
HTTP: 0

=== TOP 3 ACTIVE IPs ===
1. 10.0.2.15 -> 20 packets
2. 142.251.156.119 -> 16 packets
3. 10.0.2.3 -> 4 packets
```

---

## Key Functionalities

### 🔹 Packet Capture

Captures live packets from the network using Scapy.

### 🔹 Protocol Classification

Identifies packet types based on layers:

- TCP
- UDP
- DNS
- HTTP (via payload inspection)

### 🔹 Traffic Analysis

- Counts packets per protocol
- Tracks most active IP addresses
- Displays communication flow

### 🔹 Logging

All captured traffic is saved to a log file for further analysis.

---

## Insights from Analysis

- Frequent DNS queries indicate active domain resolution
- High UDP traffic may represent streaming or DNS-heavy communication
- Repeated packet exchange between IPs indicates ongoing sessions

---

## Limitations

- Basic HTTP detection (payload-based)
- No deep packet inspection
- Limited anomaly detection

---

## Future Enhancements

- Add anomaly detection (e.g., unusual port usage)
- Detect repeated DNS queries
- Support packet visualization
- Export logs in structured formats (CSV/JSON)
- Add filtering based on IP or port

---

## Key Learnings

- Understanding of TCP/IP protocol stack
- Hands-on packet-level network analysis
- Use of Scapy for network programming
- Basics of network debugging and monitoring

---

## 📄 License

This project is for educational purposes.
