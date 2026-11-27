"""
CyberDefense Package Entry Point
================================
Executed when running `uv run run.py` or `uv run python -m cyberdefense`.
"""

import asyncio
import socket
import sys
import uvicorn

from cyberdefense.auth import auth_store
from cyberdefense.config import settings, setup_logging

if sys.platform == "win32":
    try:
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    except Exception:
        pass


def get_local_lan_ip() -> str:
    """Detect local network IP address so remote business devices can connect."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        sock.close()
        return ip
    except Exception:
        return "127.0.0.1"


def main():
    setup_logging(settings)
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    lan_ip = get_local_lan_ip()
    auth_store.init_db()
    admin_count = len(auth_store.list_admins())
    biz_count = len(auth_store.list_businesses())
    print("=" * 68)
    print("  CYBERDEFENSE // NETWORK MULTI-TENANT AUTONOMOUS SOC")
    print("=" * 68)
    print(f"  Local Dashboard:   http://127.0.0.1:{settings.dashboard.port}")
    print(f"  Network URL (LAN): http://{lan_ip}:{settings.dashboard.port}")
    print(f"  LLM Analyst:       {settings.llm.provider.upper()}")
    print(f"  Provisioned:       {biz_count} business(es), {admin_count} admin(s)")
    if biz_count == 0 or admin_count == 0:
        print("  Run `uv run generate_credentials.py` to create business/admin credentials.")
    print("=" * 68)

    uvicorn.run(
        "cyberdefense.server:app",
        host=settings.dashboard.host,
        port=settings.dashboard.port,
        reload=False,
        loop="asyncio",
    )


if __name__ == "__main__":
    main()
