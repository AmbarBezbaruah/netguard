from scapy.all import *
from datetime import datetime
from detector import *
from alerter import print_alert, print_packet
from report import generate_html, generate_json
from colorama import Fore, Style
import os

packets_log = []

def process_packet(packet):
    timestamp = datetime.now().strftime("%H:%M:%S")
    alert = None

    # TCP packets
    if packet.haslayer(IP) and packet.haslayer(TCP):
        src = packet[IP].src
        dst = packet[IP].dst
        dport = packet[TCP].dport
        flags = packet[TCP].flags

        log = {"time": timestamp, "protocol": "TCP",
               "src": src, "dst": dst, "dport": dport}
        packets_log.append(log)
        print_packet(timestamp, "TCP", src, dst, f"→ Port {dport}")

        alert = check_port_scan(src, dport)
        if not alert: alert = check_dos(src)
        if not alert: alert = check_null_scan(src, int(flags))
        if not alert: alert = check_xmas_scan(src, int(flags))

    # UDP packets
    elif packet.haslayer(IP) and packet.haslayer(UDP):
        src = packet[IP].src
        dst = packet[IP].dst
        dport = packet[UDP].dport

        log = {"time": timestamp, "protocol": "UDP",
               "src": src, "dst": dst, "dport": dport}
        packets_log.append(log)
        print_packet(timestamp, "UDP", src, dst, f"→ Port {dport}")
        alert = check_dos(src)

    # ICMP packets
    elif packet.haslayer(IP) and packet.haslayer(ICMP):
        src = packet[IP].src
        dst = packet[IP].dst

        log = {"time": timestamp, "protocol": "ICMP",
               "src": src, "dst": dst, "dport": ""}
        packets_log.append(log)
        print_packet(timestamp, "ICMP", src, dst, "")
        alert = check_icmp_flood(src)

    # ARP packets
    elif packet.haslayer(ARP):
        src_ip = packet[ARP].psrc
        src_mac = packet[ARP].hwsrc

        log = {"time": timestamp, "protocol": "ARP",
               "src": src_ip, "dst": packet[ARP].pdst, "dport": ""}
        packets_log.append(log)
        print_packet(timestamp, "ARP", src_ip, packet[ARP].pdst, "")
        alert = check_arp_spoof(src_ip, src_mac)

    if alert:
        print_alert(alert)

def main():
    if os.geteuid() != 0:
        print("[-] Run as root: sudo python3 main.py")
        exit(1)

    print(f"\n{Fore.GREEN}╔══════════════════════════════════╗")
    print(f"║   NetGuard — IDS v1.0            ║")
    print(f"║   For authorized use only        ║")
    print(f"╚══════════════════════════════════╝{Style.RESET_ALL}\n")

    print("Available interfaces:")
    for i, iface in enumerate(get_if_list()):
        print(f"  {i+1}. {iface}")

    iface = input("\nEnter interface (e.g. eth0): ").strip()
    count = input("Packets to capture (default 100): ").strip()
    count = int(count) if count.isdigit() else 100

    print(f"\n{Fore.CYAN}[*] Monitoring: {iface}")
    print(f"[*] Started: {datetime.now().strftime('%H:%M:%S')}")
    print(f"[*] Capturing {count} packets...{Style.RESET_ALL}\n")

    try:
        sniff(iface=iface, prn=process_packet, count=count, store=False)
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}[*] Stopped by user{Style.RESET_ALL}")
    finally:
        alerts = get_alerts()
        print(f"\n{Fore.GREEN}{'='*40}")
        print(f"  Scan Complete!")
        print(f"  Packets  : {len(packets_log)}")
        print(f"  Alerts   : {len(alerts)}")
        print(f"{'='*40}{Style.RESET_ALL}")
        generate_html(packets_log, alerts, iface)
        generate_json(packets_log, alerts)

if __name__ == "__main__":
    main()
