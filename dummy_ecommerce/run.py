"""
ApexMart Standalone Business Launcher
====================================
Runs the ApexMart e-commerce web application on 0.0.0.0:5000 so it can be reached
from any device on the same local WiFi network.
"""

import argparse
import os
import socket
import sys
from pathlib import Path
import uvicorn

# Ensure project root is in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def get_local_lan_ip() -> str:
    """Detect the local machine's IP address on the WiFi LAN."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # Doesn't have to be reachable; just triggers socket interface binding
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def main():
    parser = argparse.ArgumentParser(description="ApexMart Standalone E-Commerce Server")
    parser.add_argument("--host", default=os.getenv("APEXMART_HOST", "0.0.0.0"), help="Host IP to bind (default 0.0.0.0)")
    parser.add_argument("--port", type=int, default=int(os.getenv("APEXMART_PORT", "5000")), help="Port to bind (default 5000)")
    parser.add_argument("--soc-url", default=os.getenv("CYBERDEFENSE_SOC_URL", "http://127.0.0.1:8000"), help="CyberDefense SOC server URL")
    args = parser.parse_args()

    os.environ["CYBERDEFENSE_SOC_URL"] = args.soc_url
    os.environ["APEXMART_HOST"] = args.host
    os.environ["APEXMART_PORT"] = str(args.port)

    lan_ip = get_local_lan_ip()

    print("\n" + "=" * 68)
    print(" 🏬  APEXMART E-COMMERCE // DEMO BUSINESS APPLICATION")
    print("=" * 68)
    print(f" • Local Access:       http://localhost:{args.port}")
    print(f" • WiFi LAN Access:    http://{lan_ip}:{args.port}")
    print(f" • Target Port:        {args.port}")
    print(f" • CyberDefense SOC:   {args.soc_url}")
    print("-" * 68)
    print(" 📡 SENSOR STATUS:     ACTIVE (Streaming telemetry to CyberDefense)")
    print(" 🛡️ CONTAINMENT:       FIREWALL SYNC ON (Auto-quarantines blocked IPs)")
    print("=" * 68 + "\n")

    uvicorn.run(
        "dummy_ecommerce.app.main:app",
        host=args.host,
        port=args.port,
        reload=False,
        log_level="info",
    )


if __name__ == "__main__":
    main()

