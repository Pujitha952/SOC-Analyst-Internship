#!/usr/bin/env python3
"""Blocks external IPs that raised a Critical alert. Dry run by default; --apply needs sudo."""
import csv, ipaddress, os, subprocess, sys
base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
alerts = list(csv.DictReader(open(f"{base}/detections/alerts.csv")))
internal = ipaddress.ip_network("10.0.0.0/8")
for ip in sorted({a["src_ip"] for a in alerts if a["severity"] == "Critical"}):
    try: addr = ipaddress.ip_address(ip)
    except ValueError: continue            # host names are not blocked
    if addr in internal: continue          # never auto-block internal hosts
    cmd = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
    if "--apply" in sys.argv: subprocess.run(cmd, check=True); print("BLOCKED", ip)
    else: print("DRY RUN:", " ".join(cmd))
