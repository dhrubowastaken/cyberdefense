#!/usr/bin/env python3
"""
Attacker Tool 1: Network & Endpoint Reconnaissance Scanner
==========================================================
Simulates MITRE ATT&CK T1046: Network Service Discovery & Port Scanning.
Probes target services and sensitive web endpoints to map the attack surface.
"""

import argparse
import time
import requests

PORTS_TO_SCAN = [21, 22, 23, 25, 53, 80, 443, 3306, 5000, 5432, 6379, 8080, 8443, 27017]
SENSITIVE_FILES = ["/.env", "/config.json", "/backup.sql", "/phpmyadmin", "/wp-admin", "/.git/config"]


def main():
    parser = argparse.ArgumentParser(description="Attacker Reconnaissance Scanner (T1046)")
    parser.add_argument("--target", default="http://localhost:5000", help="Target ApexMart URL (e.g. http://192.168.1.50:5000)")
    args = parser.parse_args()

    target = args.target.rstrip("/")

    print("\n" + "=" * 65)
    print(" 🦹 ATTACKER TOOLKIT // 1. RECONNAISSANCE SCANNER")
    print(f" Target: {target}")
    print(" MITRE ATT&CK: T1046 (Network Service Discovery)")
    print("=" * 65 + "\n")

    print("[*] Probing virtual network ports...")
    open_ports = []

    for port in PORTS_TO_SCAN:
        url = f"{target}/api/recon/probe-port/{port}"
        try:
            resp = requests.get(url, timeout=3)
            if resp.status_code == 403:
                print(f" [!] BLOCKED (403): Target active firewall has quarantined our IP!")
                return
            data = resp.json()
            state = data.get("state", "UNKNOWN")
            service = data.get("service", "")
            if state == "OPEN":
                print(f"  [+] Port {port:5d}/TCP : \033[92mOPEN\033[0m   ({service})")
                open_ports.append(port)
            else:
                print(f"  [-] Port {port:5d}/TCP : CLOSED ({service})")
        except requests.exceptions.RequestException as e:
            print(f"  [!] Port {port:5d}/TCP : Connection failed ({e})")
        time.sleep(0.1)

    print(f"\n[*] Found {len(open_ports)} accessible service ports: {open_ports}")
    print("\n[*] Probing sensitive administrative web paths...")

    for path in SENSITIVE_FILES:
        url = f"{target}{path}"
        try:
            resp = requests.get(url, timeout=3)
            if resp.status_code == 403:
                print(f" [!] BLOCKED (403): Target active firewall has quarantined our IP!")
                return
            print(f"  [-] Probed {path:22s} -> HTTP {resp.status_code}")
        except Exception as e:
            print(f"  [!] Error probing {path}: {e}")
        time.sleep(0.1)

    print("\n" + "=" * 65)
    print(" [✓] Reconnaissance complete. Check the CyberDefense SOC dashboard:")
    print("     A Tier 1 Port Scan Alert (T1046) should now be flagged in real time!")
    print("=" * 65 + "\n")


if __name__ == "__main__":
    main()

