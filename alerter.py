from colorama import Fore, Style, init
from datetime import datetime

init(autoreset=True)

COLORS = {
    "PORT SCAN": Fore.YELLOW,
    "DoS ATTACK": Fore.RED,
    "ICMP FLOOD": Fore.MAGENTA,
    "ARP SPOOF": Fore.RED,
    "NULL SCAN": Fore.CYAN,
    "XMAS SCAN": Fore.CYAN,
}

def print_alert(alert):
    color = COLORS.get(alert["type"], Fore.WHITE)
    print(f"\n{color}{'='*55}")
    print(f"  ⚠️  ALERT DETECTED!")
    print(f"  Type    : {alert['type']}")
    print(f"  Source  : {alert['src']}")
    print(f"  Time    : {alert['time']}")
    print(f"  Details : {alert['details']}")
    print(f"{'='*55}{Style.RESET_ALL}\n")

def print_packet(timestamp, proto, src, dst, extra=""):
    print(f"{Fore.GREEN}[{timestamp}]{Style.RESET_ALL} "
          f"{Fore.CYAN}{proto:<6}{Style.RESET_ALL} "
          f"{src} → {dst} {extra}")
