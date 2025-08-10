import os
import sys
import json
import csv
import platform
from datetime import datetime
from scapy.all import ARP, Ether, srp, conf
from colorama import init, Fore
import pandas as pd
from mac_vendor_lookup import MacLookup
from ping3 import ping
import ipaddress
import nmap
from pysnmp.hlapi import *
import socket
import concurrent.futures


def get_desktop_path():
    """
    Returns the path to the user's desktop based on the operating system.
    """
    user_home = os.path.expanduser("~")
    system = platform.system()
    if system == "Windows":
        return os.path.join(user_home, "Desktop")
    elif system == "Darwin":  # MacOS
        return os.path.join(user_home, "Desktop")
    else:  # Linux
        return os.path.join(user_home, "Desktop")


init(autoreset=True)

vendor_lookup = MacLookup()


def initialize_vendor_lookup():
    """
    Updates the MAC vendor database.
    """
    try:
        vendor_lookup.update_vendors()
    except Exception as e:
        print(Fore.RED + f"Vendor database update error: {e}")


def get_vendor(mac):
    """
    Returns the vendor name for a given MAC address.
    """
    try:
        return vendor_lookup.lookup(mac)
    except Exception:
        return "Unknown"


def get_hostname(ip):
    """
    Returns the hostname for a given IP address using DNS reverse lookup.
    """
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "Unknown"


def get_snmp_info(ip, community='public'):
    """
    Retrieves SNMP system description and system name from a device.
    """
    try:
        iterator = getCmd(
            SnmpEngine(),
            CommunityData(community, mpModel=0),
            UdpTransportTarget((ip, 161), timeout=1, retries=0),
            ContextData(),
            ObjectType(ObjectIdentity('1.3.6.1.2.1.1.1.0')),  # sysDescr
            ObjectType(ObjectIdentity('1.3.6.1.2.1.1.5.0'))   # sysName
        )
        errorIndication, errorStatus, errorIndex, varBinds = next(iterator)
        if errorIndication or errorStatus:
            return "Unknown", "Unknown"
        sysDescr = str(varBinds[0][1])
        sysName = str(varBinds[1][1])
        return sysDescr, sysName
    except Exception:
        return "Unknown", "Unknown"


def get_netbios_name(ip):
    """
    Placeholder for NetBIOS name retrieval.
    Currently returns DNS reverse lookup as fallback.
    """
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "Unknown"


def get_dns_reverse_lookup(ip):
    """
    Performs DNS reverse lookup to get hostname from IP.
    """
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "Unknown"


def enrich_client_info(client, community='public'):
    """
    Enriches a client dictionary with SNMP, NetBIOS, DNS reverse lookup and OS info.
    """
    ip = client['ip']
    # SNMP info
    snmp_descr, snmp_name = get_snmp_info(ip, community)
    client['snmp_sysdescr'] = snmp_descr
    client['snmp_sysname'] = snmp_name
    # NetBIOS name
    client['netbios'] = get_netbios_name(ip)
    # DNS reverse lookup
    client['dns_reverse'] = get_dns_reverse_lookup(ip)
    # OS info (default Unknown, can be updated later)
    if 'os' not in client:
        client['os'] = 'Unknown'


def scan_network(ip_range="192.168.1.1/24", timeout=2):
    """
    Performs an ARP scan on the specified IP range.
    Returns a list of clients with basic info: IP, MAC, vendor, hostname.
    """
    conf.verb = 0
    print(Fore.CYAN + f"[+] Starting ARP scan on network: {ip_range}")

    arp = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp

    result = srp(packet, timeout=timeout, verbose=0)[0]

    clients = []
    for sent, received in result:
        ip = received.psrc
        mac = received.hwsrc
        vendor = get_vendor(mac)
        hostname = get_hostname(ip)
        client = {
            'ip': ip,
            'mac': mac,
            'vendor': vendor,
            'hostname': hostname
        }
        enrich_client_info(client)
        clients.append(client)

    print(Fore.GREEN + f"[+] Found {len(clients)} devices via ARP scan.\n")
    return clients


def icmp_ping(ip, timeout=1):
    """
    Sends an ICMP ping to the specified IP address.
    Returns True if host is alive, False otherwise.
    """
    try:
        response = ping(ip, timeout=timeout)
        return response is not None
    except Exception:
        return False


def ping_host(ip):
    """
    Pings a host and returns a client dict if alive, else None.
    MAC and vendor are unknown here.
    """
    if icmp_ping(ip):
        hostname = get_hostname(ip)
        client = {
            'ip': ip,
            'mac': 'Unknown',
            'vendor': 'Unknown',
            'hostname': hostname
        }
        enrich_client_info(client)
        return client
    return None


def passive_active_scan(ip_range):
    """
    Performs ARP scan and ICMP ping sweep (multithreaded) to discover active hosts.
    Returns combined list of clients with enriched info.
    """
    arp_clients = scan_network(ip_range)
    arp_ips = set(client['ip'] for client in arp_clients)

    network = ipaddress.ip_network(ip_range, strict=False)
    all_hosts = list(network.hosts())

    print(Fore.CYAN + "[*] Starting ICMP ping sweep with multithreading...")

    active_clients = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
        futures = {executor.submit(ping_host, str(ip)): ip for ip in all_hosts if str(ip) not in arp_ips}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                active_clients.append(result)

    all_clients = arp_clients + active_clients
    print(Fore.GREEN + f"[+] Total devices found (ARP + ICMP): {len(all_clients)}\n")
    return all_clients


def nmap_host_discovery(ip_range):
    """
    Performs an Nmap scan with OS detection on the specified IP range.
    Returns a list of clients with enriched info including OS.
    """
    print(Fore.CYAN + "[*] Starting Nmap host discovery with OS detection...")
    nm = nmap.PortScanner()
    try:
        nm.scan(hosts=ip_range, arguments='-O -sS')  # OS detection and SYN scan
    except Exception as e:
        print(Fore.RED + f"[!] Nmap scan error: {e}")
        return []

    hosts = []
    for host in nm.all_hosts():
        ip = host
        mac = nm[host]['addresses'].get('mac', 'Unknown')
        vendor = get_vendor(mac) if mac != 'Unknown' else 'Unknown'
        hostname = nm[host].hostname() if nm[host].hostname() else get_hostname(ip)
        os_info = 'Unknown'
        try:
            osmatches = nm[host].get('osmatch', [])
            if osmatches:
                os_info = osmatches[0]['name']
        except Exception:
            os_info = 'Unknown'
        client = {
            'ip': ip,
            'mac': mac,
            'vendor': vendor,
            'hostname': hostname,
            'os': os_info
        }
        enrich_client_info(client)
        hosts.append(client)

    print(Fore.GREEN + f"[+] Nmap found {len(hosts)} hosts.\n")
    return hosts


def print_clients(clients):
    """
    Prints the list of clients in a formatted table.
    """
    header = (f"{'IP Address':<16} {'MAC Address':<20} {'Vendor':<20} "
              f"{'Host Name':<25} {'OS':<20} {'SNMP SysName':<25} "
              f"{'NetBIOS':<25} {'DNS Reverse'}")
    print(Fore.YELLOW + header)
    print(Fore.YELLOW + "-" * len(header))
    for client in clients:
        ip = client['ip']
        mac = client['mac']
        vendor = client.get('vendor', 'Unknown')
        hostname = client.get('hostname', 'Unknown')
        os_info = client.get('os', 'Unknown')
        snmp_name = client.get('snmp_sysname', 'Unknown')
        netbios_name = client.get('netbios', 'Unknown')
        dns_reverse = client.get('dns_reverse', 'Unknown')
        print(Fore.GREEN + f"{ip:<16} {Fore.MAGENTA}{mac:<20} {Fore.CYAN}{vendor:<20} "
              f"{Fore.WHITE}{hostname:<25} {os_info:<20} {snmp_name:<25} "
              f"{netbios_name:<25} {dns_reverse}")


def save_to_json(clients, filename):
    """
    Saves the clients list to a JSON file.
    """
    with open(filename, 'w', encoding='utf-8') as f:
        json.dump(clients, f, indent=4, ensure_ascii=False)
    print(Fore.BLUE + f"[+] JSON file saved: {filename}")


def save_to_csv(clients, filename):
    """
    Saves the clients list to a CSV file.
    """
    keys = ['ip', 'mac', 'vendor', 'hostname', 'os',
            'snmp_sysdescr', 'snmp_sysname', 'netbios', 'dns_reverse']
    with open(filename, 'w', newline='', encoding='utf-8') as f:
        dict_writer = csv.DictWriter(f, fieldnames=keys)
        dict_writer.writeheader()
        dict_writer.writerows(clients)
    print(Fore.BLUE + f"[+] CSV file saved: {filename}")


def save_to_html(clients, filename, ip_range, timestamp):
    """
    Saves the clients list to an HTML file with styled table.
    """
    df = pd.DataFrame(clients)
    style = """
    <style>
    body { 
        font-family: Arial, sans-serif; 
        background-color: #121212; 
        color: #e0e0e0; 
        padding: 20px; 
    }
    h2 { 
        color: #bb86fc; 
    }
    table {
        border-collapse: collapse; 
        width: 100%; 
        background-color: #1e1e1e; 
        box-shadow: 0 0 15px rgba(187, 134, 252, 0.4);
        border-radius: 8px;
        overflow: hidden;
    }
    th, td {
        text-align: left; 
        padding: 12px; 
        border-bottom: 1px solid #333;
    }
    th {
        background-color: #3700b3; 
        color: #ffffff;
    }
    tr:hover {
        background-color: #333333;
    }
    p {
        color: #cccccc;
    }
    </style>
    """
    html_content = f"""
    <html>
    <head><meta charset='utf-8'><title>Network Scan Report</title>{style}</head>
    <body>
        <h2>Network Scan Report</h2>
        <p><strong>Scan Time:</strong> {timestamp}</p>
        <p><strong>IP Range:</strong> {ip_range}</p>
        {df.to_html(index=False, escape=False)}
    </body>
    </html>
    """
    with open(filename, 'w', encoding='utf-8') as f:
        f.write(html_content)
    print(Fore.BLUE + f"[+] HTML file saved: {filename}")


def main():
    """
    Main function to run the network scanner and handle user interaction.
    """
    initialize_vendor_lookup()
    default_ip_range = "192.168.1.1/24"
    print(Fore.CYAN + "Welcome to the Network Scanner!")
    ip_range = input(f"Enter IP range to scan (default {default_ip_range}): ").strip()
    if not ip_range:
        ip_range = default_ip_range

    # Perform ARP + ICMP scan
    clients = passive_active_scan(ip_range)

    # Uncomment below to include Nmap host discovery (may take longer)
    # nmap_clients = nmap_host_discovery(ip_range)
    # existing_ips = set(c['ip'] for c in clients)
    # for nc in nmap_clients:
    #     if nc['ip'] not in existing_ips:
    #         clients.append(nc)

    if not clients:
        print(Fore.RED + "No devices found during the scan.")
        sys.exit(0)

    print_clients(clients)

    desktop = get_desktop_path()
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    json_file = os.path.join(desktop, f"network_scan_{timestamp}.json")
    csv_file = os.path.join(desktop, f"network_scan_{timestamp}.csv")
    html_file = os.path.join(desktop, f"network_scan_{timestamp}.html")

    save_json = input("Save JSON file? (Y/n): ").strip().lower()
    if save_json in ['y', 'yes', '']:
        save_to_json(clients, json_file)

    save_csv = input("Save CSV file? (Y/n): ").strip().lower()
    if save_csv in ['y', 'yes', '']:
        save_to_csv(clients, csv_file)

    save_html = input("Save HTML file? (Y/n): ").strip().lower()
    if save_html in ['y', 'yes', '']:
        save_to_html(clients, html_file, ip_range, timestamp)

    print(Fore.CYAN + "\nScan and saving processes completed. Thank you for using the Network Scanner!")


if __name__ == "__main__":
    main()