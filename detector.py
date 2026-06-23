from collections import defaultdict
from datetime import datetime

# Thresholds
PORT_SCAN_THRESHOLD = 10    # ports in 3 seconds
DOS_THRESHOLD = 100         # packets in 1 second
ICMP_THRESHOLD = 20         # pings in 1 second

# Tracking dictionaries
port_scan_tracker = defaultdict(set)    # IP → set of ports
dos_tracker = defaultdict(int)          # IP → packet count
icmp_tracker = defaultdict(int)         # IP → ping count
arp_table = {}                          # IP → MAC mapping
timestamps = defaultdict(list)          # IP → list of timestamps

alerts = []

def log_alert(alert_type, src, details=""):
    timestamp = datetime.now().strftime("%H:%M:%S")
    alert = {
        "time": timestamp,
        "type": alert_type,
        "src": src,
        "details": details
    }
    alerts.append(alert)
    return alert

def check_port_scan(src_ip, dst_port):
    """Detect if one IP is hitting too many ports"""
    port_scan_tracker[src_ip].add(dst_port)
    if len(port_scan_tracker[src_ip]) >= PORT_SCAN_THRESHOLD:
        ports = sorted(port_scan_tracker[src_ip])
        port_scan_tracker[src_ip].clear()
        return log_alert(
            "PORT SCAN",
            src_ip,
            f"Scanned {len(ports)} ports: {ports[:5]}..."
        )
    return None

def check_dos(src_ip):
    """Detect DoS — too many packets from one IP"""
    dos_tracker[src_ip] += 1
    if dos_tracker[src_ip] >= DOS_THRESHOLD:
        count = dos_tracker[src_ip]
        dos_tracker[src_ip] = 0
        return log_alert(
            "DoS ATTACK",
            src_ip,
            f"{count} packets in rapid succession"
        )
    return None

def check_icmp_flood(src_ip):
    """Detect ICMP ping flood"""
    icmp_tracker[src_ip] += 1
    if icmp_tracker[src_ip] >= ICMP_THRESHOLD:
        count = icmp_tracker[src_ip]
        icmp_tracker[src_ip] = 0
        return log_alert(
            "ICMP FLOOD",
            src_ip,
            f"{count} ICMP packets detected"
        )
    return None

def check_arp_spoof(src_ip, src_mac):
    """Detect ARP spoofing — IP mapped to different MAC"""
    if src_ip in arp_table:
        if arp_table[src_ip] != src_mac:
            return log_alert(
                "ARP SPOOF",
                src_ip,
                f"MAC changed from {arp_table[src_ip]} to {src_mac}"
            )
    else:
        arp_table[src_ip] = src_mac
    return None

def check_null_scan(src_ip, flags):
    """Detect NULL scan — TCP packet with no flags"""
    if flags == 0:
        return log_alert(
            "NULL SCAN",
            src_ip,
            "TCP packet with no flags detected"
        )
    return None

def check_xmas_scan(src_ip, flags):
    """Detect XMAS scan — FIN+PSH+URG flags"""
    if flags == 0x029:
        return log_alert(
            "XMAS SCAN",
            src_ip,
            "TCP XMAS scan detected (FIN+PSH+URG)"
        )
    return None

def get_alerts():
    return alerts
