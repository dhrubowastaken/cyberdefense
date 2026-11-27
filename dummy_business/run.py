#!/usr/bin/env python3
"""
ApexMart Direct Business Client Launcher
========================================
Prompts for missing CyberDefense connection settings on interactive terminals,
warns clearly if unconfigured or disconnected, and launches ApexMart on 0.0.0.0:5000.

Run directly with: uv run run.py
"""

import argparse
import getpass
import os
from pathlib import Path
import socket
import sys
import uvicorn

sys.path.insert(0, str(Path(__file__).resolve().parent))

from app.config import ENV_PATH, get_soc_connection_settings, load_env_file, save_env_file


def get_local_lan_ip() -> str:
    """Detect local machine IP on the LAN."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        sock.close()
        return ip
    except Exception:
        return "127.0.0.1"


def prompt_missing_soc_settings() -> tuple[str, str, str]:
    """Ask the operator in terminal if CyberDefense URL or business credentials are missing."""
    soc_url, biz_id, biz_secret = get_soc_connection_settings()
    if biz_id and biz_secret and soc_url:
        return soc_url, biz_id, biz_secret

    if not sys.stdin.isatty():
        return soc_url, biz_id, biz_secret

    print("\n" + "-" * 68)
    print("  CYBERDEFENSE SOC CONNECTION SETUP (.env values missing)")
    print("  Press Enter on Business ID to skip and run standalone (unprotected).")
    print("-" * 68)

    entered_url = input(f"  CyberDefense Server URL [{soc_url or 'http://127.0.0.1:8000'}]: ").strip()
    if entered_url:
        soc_url = entered_url.rstrip("/")

    if not biz_id:
        biz_id = input("  Business ID (e.g. apexmart): ").strip().lower()

    if biz_id and not biz_secret:
        try:
            biz_secret = getpass.getpass("  Business Secret: ").strip()
        except Exception:
            biz_secret = input("  Business Secret: ").strip()

    os.environ["CYBERDEFENSE_SOC_URL"] = soc_url
    if biz_id:
        os.environ["BUSINESS_ID"] = biz_id
    if biz_secret:
        os.environ["BUSINESS_SECRET"] = biz_secret

    if biz_id and biz_secret:
        save_choice = input(f"  Save credentials to {ENV_PATH}? [Y/n]: ").strip().lower()
        if save_choice in ("", "y", "yes"):
            save_env_file({
                "CYBERDEFENSE_SOC_URL": soc_url,
                "BUSINESS_ID": biz_id,
                "BUSINESS_SECRET": biz_secret,
            })
            print(f"  Saved connection config to {ENV_PATH}")

    return soc_url, biz_id, biz_secret


def main():
    load_env_file()
    parser = argparse.ArgumentParser(description="ApexMart Standalone Business Server")
    parser.add_argument("--host", default=os.getenv("APEXMART_HOST", "0.0.0.0"), help="Host IP to bind")
    parser.add_argument("--port", type=int, default=int(os.getenv("APEXMART_PORT", "5000")), help="Port to bind")
    parser.add_argument("--soc-url", default=os.getenv("CYBERDEFENSE_SOC_URL", ""), help="External CyberDefense SOC URL")
    parser.add_argument("--business-id", default=os.getenv("BUSINESS_ID", ""), help="Registered Business ID")
    parser.add_argument("--business-secret", default=os.getenv("BUSINESS_SECRET", ""), help="Registered Business Secret")
    parser.add_argument("--no-prompt", action="store_true", help="Skip interactive terminal prompt")
    args = parser.parse_args()

    if args.soc_url:
        os.environ["CYBERDEFENSE_SOC_URL"] = args.soc_url.rstrip("/")
    if args.business_id:
        os.environ["BUSINESS_ID"] = args.business_id.strip().lower()
    if args.business_secret:
        os.environ["BUSINESS_SECRET"] = args.business_secret.strip()

    if not args.no_prompt:
        soc_url, biz_id, biz_secret = prompt_missing_soc_settings()
    else:
        soc_url, biz_id, biz_secret = get_soc_connection_settings()

    os.environ["APEXMART_HOST"] = args.host
    os.environ["APEXMART_PORT"] = str(args.port)
    lan_ip = get_local_lan_ip()

    print("\n" + "=" * 68)
    print("  APEXMART E-COMMERCE // BUSINESS CLIENT")
    print("=" * 68)
    print(f"  Local Access:       http://localhost:{args.port}")
    print(f"  Network Access:     http://{lan_ip}:{args.port}")
    print(f"  CyberDefense SOC:   {soc_url}")
    if biz_id and biz_secret:
        print(f"  Business Identity:  {biz_id} (background rescan every 5s)")
    else:
        print("  [WARN] NOT CONNECTED TO CYBERDEFENSE: Missing BUSINESS_ID/BUSINESS_SECRET in .env")
        print("         Running standalone. Add credentials to .env or restart to connect (rescan active).")
    print("=" * 68 + "\n")

    uvicorn.run(
        "app.main:app",
        host=args.host,
        port=args.port,
        reload=False,
        log_level="info",
    )


if __name__ == "__main__":
    main()
