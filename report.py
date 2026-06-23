import json
from datetime import datetime

def generate_html(packets, alerts, target_iface):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    alert_rows = ""
    for a in alerts:
        color = {
            "PORT SCAN": "#ff9800",
            "DoS ATTACK": "#f44336",
            "ICMP FLOOD": "#9c27b0",
            "ARP SPOOF": "#f44336",
            "NULL SCAN": "#2196f3",
            "XMAS SCAN": "#2196f3",
        }.get(a["type"], "#fff")

        alert_rows += f"""
        <tr>
            <td>{a['time']}</td>
            <td><span style='color:{color};font-weight:bold'>{a['type']}</span></td>
            <td>{a['src']}</td>
            <td>{a['details']}</td>
        </tr>"""

    packet_rows = ""
    for p in packets[-50:]:  # Last 50 packets
        packet_rows += f"""
        <tr>
            <td>{p.get('time','')}</td>
            <td>{p.get('protocol','')}</td>
            <td>{p.get('src','')}</td>
            <td>{p.get('dst','')}</td>
            <td>{p.get('dport','')}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html>
<head>
    <title>NetGuard IDS Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; background: #0f0f0f; color: #fff; padding: 30px; }}
        h1 {{ color: #00ff88; }}
        h2 {{ color: #00bcd4; border-bottom: 1px solid #333; padding-bottom: 8px; }}
        table {{ width: 100%; border-collapse: collapse; margin-bottom: 30px; }}
        th {{ background: #1a1a2e; color: #00ff88; padding: 10px; text-align: left; }}
        td {{ padding: 8px 10px; border-bottom: 1px solid #222; }}
        tr:hover {{ background: #1a1a1a; }}
        .stat {{ display: inline-block; background: #1a1a2e; padding: 15px 25px;
                 margin: 10px; border-radius: 8px; border-left: 4px solid #00ff88; }}
        .stat h3 {{ margin: 0; color: #00ff88; font-size: 2em; }}
        .stat p {{ margin: 0; color: #aaa; }}
    </style>
</head>
<body>
    <h1>🛡️ NetGuard — IDS Report</h1>
    <p>Generated: {timestamp} | Interface: {target_iface}</p>

    <div>
        <div class="stat"><h3>{len(packets)}</h3><p>Packets Captured</p></div>
        <div class="stat"><h3>{len(alerts)}</h3><p>Alerts Generated</p></div>
        <div class="stat"><h3>{len(set(a['type'] for a in alerts))}</h3><p>Attack Types</p></div>
    </div>

    <h2>⚠️ Alerts</h2>
    <table>
        <tr><th>Time</th><th>Type</th><th>Source IP</th><th>Details</th></tr>
        {alert_rows if alert_rows else "<tr><td colspan='4'>No alerts detected</td></tr>"}
    </table>

    <h2>📦 Recent Packets</h2>
    <table>
        <tr><th>Time</th><th>Protocol</th><th>Source</th><th>Destination</th><th>Port</th></tr>
        {packet_rows}
    </table>
</body>
</html>"""

    with open("report.html", "w") as f:
        f.write(html)
    print("[+] HTML report saved to report.html")

def generate_json(packets, alerts):
    report = {
        "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_packets": len(packets),
        "total_alerts": len(alerts),
        "alerts": alerts,
        "packets": packets[-100:]
    }
    with open("report.json", "w") as f:
        json.dump(report, f, indent=4)
    print("[+] JSON report saved to report.json")
