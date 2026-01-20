# Network Sniffer with GUI (Python)

This project is a basic network packet sniffer built using Python and Tkinter.
It captures and analyzes network traffic to help understand how data flows
across a network and how common protocols work.

The tool supports both live packet capture (optional) and offline PCAP file
analysis, making it usable even on systems without packet capture drivers.

---

## 🔹 Features

- Live network packet sniffing (Windows requires Npcap)
- Offline PCAP file analysis (no driver required)
- GUI-based packet visualization using Tkinter
- Display of:
  - Source IP
  - Destination IP
  - Protocol (TCP / UDP / ICMP)
  - Website / domain name
  - Packet payload (limited view)
- Post-capture filtering:
  - ALL packets
  - TCP packets
  - UDP packets
  - HTTP traffic
  - HTTPS (TLS-encrypted) traffic
- Color-highlighted packets for easy analysis
- Live packet counter
- Save captured packets as `.pcap` files
- Open and analyze existing `.pcap` files
- Clean and beginner-friendly interface

---

## 🛠 Technologies Used

- Python 3
- Scapy (packet capture & analysis)
- Tkinter (GUI)
- Npcap (optional, for live capture on Windows)

---

## 📁 Project Structure

network_sniffer/
│
├── gui_sniffer.py        # Main application file
├── sample_traffic.pcap  # Sample PCAP file for offline testing
├── screenshots/         # Project screenshots
│   ├── main_ui.png
│   ├── live_capture.png
│   ├── filter_view.png
└── README.md

How to Run the Project
### 1. Install Python
Download Python from https://www.python.org  
(Check "Add Python to PATH" during installation)

### 2. Install Required Library
pip install scapy

### 3. (Optional) Install Npcap for Live Sniffing
https://npcap.com/#download  
Enable "WinPcap compatible mode" during installation.

### 4. Run the Application
python gui_sniffer.py

Usage Instructions
- Click "Start" to begin live packet capture
- Open any website to generate traffic
- Click "Stop" to stop capturing
- Use the filter dropdown to view TCP / UDP / HTTP / HTTPS packets
- Click "Save PCAP" to save captured packets
- Click "Open PCAP" to analyze an existing PCAP file


output image 

![alt text](screenshor1.png) ![alt text](Screenshot2.png)