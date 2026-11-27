#!/usr/bin/env python3
"""
Attack Stage 1: Black-Box Reconnaissance & Web Path Enumeration (MITRE T1046)
=============================================================================
Independent external scanner:
  - Phase A: Paced TCP connect port scan on target host.
  - Crawls public landing HTML and robots.txt to discover routes.
  - Phase B: Slowly probes sensitive endpoints/files, reporting live 429 Security Holds and 403 Blocks.
"""

import argparse
import re
import socket
import time
from urllib.parse import urljoin, urlparse

import httpx

COMMON_PORTS = [21, 22, 23, 80, 443, 3306, 5000, 5432, 6379, 8000, 8080, 9000]
ENUM_PATHS = [
    "/.env",
    "/.git/config",
    "/backup.sql",
    "/config.json",
    "/phpmyadmin",
    "/wp-admin",
    "/server-status",
    "/swagger.json",
    "/actuator/env",
    "/.htaccess",
    "/admin",
    "/login",
    "/register",
    "/profile",
    "/api/users",
    "/api/customers",
    "/api/admin",
    "/api/admin/customers/export",
    "/api/debug",
    "/metrics",
]


def scan_tcp_ports(host: str, ports: list[int], tcp_delay: float) -> list[int]:
    open_ports: list[int] = []
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.4)
        try:
            if sock.connect_ex((host, port)) == 0:
                print(f"  [+]  {port:4d}/TCP : OPEN")
                open_ports.append(port)
        except OSError:
            pass
        finally:
            sock.close()
        time.sleep(tcp_delay)
    return open_ports


def discover_routes(client: httpx.Client, target: str) -> list[str]:
    found: set[str] = set()
    try:
        home = client.get(f"{target}/")
        for href in re.findall(r'href=["\']([^"\']+)["\']', home.text):
            if href.startswith("/") and not href.startswith("//"):
                found.add(href.split("?")[0])
    except httpx.RequestError:
        pass

    try:
        robots = client.get(f"{target}/robots.txt")
        if robots.status_code == 200:
            for line in robots.text.splitlines():
                if ":" in line:
                    _, val = line.split(":", 1)
                    route = val.strip()
                    if route.startswith("/"):
                        found.add(route)
    except httpx.RequestError:
        pass

    return sorted(found)


def run_recon(target: str, delay: float = 0.95, tcp_delay: float = 0.3) -> None:
    target = target.rstrip("/")
    parsed = urlparse(target)
    host = parsed.hostname or "127.0.0.1"

    print("\n" + "=" * 65)
    print(" ATTACK STAGE 1 // BLACK-BOX PORT SCAN & WEB ENUMERATION")
    print(f" Target: {target}")
    print("=" * 65)

    print(f"\n[*] Phase A: Running paced TCP connect port scan on {host}...")
    open_ports = scan_tcp_ports(host, COMMON_PORTS, tcp_delay=tcp_delay)
    print(f"[*] Discovered open TCP ports: {open_ports}\n")

    with httpx.Client(timeout=18.0, follow_redirects=False) as client:
        crawled = discover_routes(client, target)
        print(f"[*] Crawled routes from HTML/robots.txt: {crawled}\n")
        time.sleep(delay)

        print(f"[*] Phase B: Enumerating web endpoints & sensitive files ({delay:.2f}s pacing)...")
        blocked_count = 0
        for path in ENUM_PATHS:
            url = urljoin(target + "/", path.lstrip("/"))
            try:
                resp = client.get(url)
                if resp.status_code == 429:
                    msg = resp.json().get("message", "Temporary security hold") if "json" in resp.headers.get("content-type", "") else "Hold"
                    print(f"  [HOLD ] {path:<28} -> HTTP 429 ({msg})")
                elif resp.status_code == 403 and "ACCESS_DENIED" in resp.text:
                    blocked_count += 1
                    print(f"  [BLOCK] {path:<28} -> HTTP 403 PERIMETER FIREWALL DROP")
                    if blocked_count >= 2:
                        print("\n [!] Active perimeter containment stopped further reconnaissance.")
                        break
                elif resp.status_code in (200, 301, 302, 303, 401, 403):
                    print(f"  [FOUND] {path:<28} -> HTTP {resp.status_code}")
                else:
                    print(f"  [MISS ] {path:<28} -> HTTP {resp.status_code}")
            except httpx.RequestError as exc:
                print(f"  [ERR  ] {path:<28} -> {exc}")
            time.sleep(delay)

    print("\n" + "=" * 65)
    print(" Reconnaissance complete. Target endpoints mapped.")
    print("=" * 65 + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Black-box network & HTTP reconnaissance scanner")
    parser.add_argument("--target", default="http://127.0.0.1:5000", help="Target HTTP URL")
    parser.add_argument("--delay", type=float, default=0.95, help="Delay between HTTP probes (seconds)")
    args = parser.parse_args()
    run_recon(args.target, delay=args.delay)
