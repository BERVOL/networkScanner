

# Network Scanner - IP & MAC Address Discovery Tool

## Overview

This project is a comprehensive network scanner tool designed to discover devices on a local network. It identifies active hosts by scanning their IP and MAC addresses, determines the device manufacturers, hostnames, and operating system details. The scanner supports multiple output formats (JSON, CSV, HTML) and provides detailed reports with a modern, colorful console interface. It leverages multiple network scanning techniques including ARP scanning, ICMP ping sweep, and Nmap integration for advanced detection.

---

## Features

- **IP and MAC Address Discovery:** Detects active devices within the specified IP range.
- **Manufacturer Lookup:** Uses MAC address OUI to identify device vendors.
- **Hostname & DNS Reverse Lookup:** Resolves hostnames and performs DNS reverse lookups.
- **Operating System Detection:** Uses Nmap OS fingerprinting to estimate the operating system.
- **SNMP & NetBIOS Integration:** Collects additional device info via SNMP and NetBIOS protocols.
- **Multi-threaded ICMP Ping Sweep:** Speeds up scanning by performing parallel ping requests.
- **Multi-Interface Support:** (Optional) Scan all network interfaces on the host machine.
- **Multiple Output Formats:** Generates detailed reports in JSON, CSV, and styled HTML.
- **User-friendly Console Output:** Color-coded and well-formatted display of scan results.
- **Configurable IP Range:** Supports scanning custom IP ranges or entire subnets.

---

## Installation

1. Clone the repository:

   ```bash
   git clone https://github.com/yourusername/network-scanner.git
   cd networkScanner
   ```

2. Install required dependencies:

   ```bash
   pip install -r requirements.txt
   ```

   The main dependencies include:

   - `scapy` — for packet crafting and network scanning
   - `colorama` — for colorful console output
   - `pandas` — for data manipulation and report generation
   - `mac-vendor-lookup` — for MAC address vendor identification
   - `ping3` — for ICMP ping
   - `python-nmap` — for Nmap integration
   - `pysnmp` — for SNMP queries
   - `netifaces` — for network interface handling (optional)
   - `concurrent.futures` — for multithreading (built-in Python module)

---

## Usage

Run the scanner script:

```bash
python scan.py
```

- You will be prompted to enter an IP range (e.g., `192.168.1.1/24`). Press Enter to scan the default range.
- Choose which report formats to save (JSON, CSV, HTML).
- The scanner will display progress and estimated time remaining during ICMP ping sweeps.
- Final results will be displayed in the console and saved to your desktop (or configured output folder).

---

## How It Works

1. **ARP Scan:** Quickly detects devices responding to ARP requests in the subnet.
2. **ICMP Ping Sweep:** Actively pings all hosts in the subnet to discover devices that might not respond to ARP.
3. **Nmap Integration:** Uses Nmap to discover hosts and perform OS detection with TCP SYN scans.
4. **Data Enrichment:** Fetches manufacturer, hostname, SNMP, NetBIOS, and DNS reverse information to enrich device profiles.
5. **Multithreading:** Improves scanning speed by sending multiple ping requests concurrently.
6. **Report Generation:** Creates detailed reports in multiple formats for easy analysis and sharing.

---

## Contributing

Contributions are welcome! Feel free to open issues or submit pull requests for new features, bug fixes, or improvements.

---

## License

This project is licensed under the MIT License.

