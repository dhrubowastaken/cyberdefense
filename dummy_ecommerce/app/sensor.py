"""
CyberDefense Sensor Middleware for ApexMart
===========================================
Plugs into FastAPI to:
1. Intercept incoming requests and enforce active CyberDefense firewall containment (403 Quarantine).
2. Asynchronously stream normalized security telemetry (LogEvents) to the SOC backend in real time.
3. Keep an in-memory synchronized cache of blocked IPs.
"""

import asyncio
from datetime import datetime
import json
import logging
from typing import Any, Callable, Coroutine
from urllib.parse import urlparse

from fastapi import Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
import httpx

from dummy_ecommerce.app.config import SOC_URL, PORT

logger = logging.getLogger("apexmart.sensor")


class CyberDefenseSensor(BaseHTTPMiddleware):
    """Real-time security sensor & containment enforcement agent."""

    instance: "CyberDefenseSensor | None" = None

    def __init__(self, app, soc_url: str = SOC_URL):
        super().__init__(app)
        self.soc_url = soc_url.rstrip("/")
        self._blocked_ips: set[str] = set()
        self._last_sync_time: float = 0.0
        self._sync_lock = asyncio.Lock()
        self._client: httpx.AsyncClient | None = None
        CyberDefenseSensor.instance = self

    async def get_http_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=1.0)
        return self._client

    async def sync_firewall_rules(self, force: bool = False) -> None:
        """Poll CyberDefense SOC for newly blocked IPs."""
        import time
        now = time.time()
        if not force and (now - self._last_sync_time < 2.0):
            return

        async with self._sync_lock:
            if not force and (now - self._last_sync_time < 2.0):
                return
            try:
                client = await self.get_http_client()
                resp = await client.get(f"{self.soc_url}/api/firewall/blocked-ips")
                if resp.status_code == 200:
                    blocked_list = resp.json()
                    self._blocked_ips = set(blocked_list)
                    self._last_sync_time = now
            except Exception as e:
                logger.debug(f"Could not reach CyberDefense SOC firewall check: {e}")

    def is_ip_blocked(self, ip: str) -> bool:
        return ip in self._blocked_ips

    async def send_telemetry(self, event_data: dict[str, Any]) -> None:
        """Fire-and-forget asynchronous telemetry dispatcher to SOC."""
        try:
            client = await self.get_http_client()
            await client.post(
                f"{self.soc_url}/api/telemetry/event",
                json=event_data,
            )
        except Exception as e:
            logger.debug(f"Telemetry dispatch error: {e}")

    async def dispatch(self, request: Request, call_next: Callable[[Request], Coroutine[Any, Any, Response]]) -> Response:
        # Determine Client Source IP
        client_ip = request.headers.get("x-forwarded-for")
        if client_ip:
            client_ip = client_ip.split(",")[0].strip()
        else:
            client_ip = request.client.host if request.client else "127.0.0.1"

        client_port = request.client.port if request.client else 0

        # Background sync blocked list
        await self.sync_firewall_rules()

        # ── 1. ACTIVE FIREWALL CONTAINMENT CHECK ────────────────────
        if self.is_ip_blocked(client_ip):
            logger.warning(f"[FIREWALL ENFORCEMENT] Dropping request from blocked IP: {client_ip} -> {request.url.path}")

            # Notify SOC that blocked attacker was dropped
            user_val = request.state.user.get("username", "-") if getattr(request.state, "user", None) else "-"
            asyncio.create_task(
                self.send_telemetry({
                    "source_ip": client_ip,
                    "source_port": client_port,
                    "dest_ip": request.url.hostname or "127.0.0.1",
                    "dest_port": request.url.port or PORT,
                    "protocol": "TCP",
                    "event_type": "CONNECTION",
                    "user": user_val,
                    "status": "BLOCKED",
                    "bytes_transferred": 0,
                    "details": f"[FIREWALL PERIMETER DROP] Blocked attacker {client_ip} attempted to access {request.url.path}",
                    "label": "BLOCKED_ATTACK",
                })
            )

            # Return 403 Forbidden response
            if "application/json" in request.headers.get("accept", "") or request.url.path.startswith("/api/"):
                return JSONResponse(
                    status_code=403,
                    content={
                        "error": "ACCESS_DENIED",
                        "status": 403,
                        "ip": client_ip,
                        "message": "Quarantined by CyberDefense SOAR Active Perimeter Firewall.",
                        "timestamp": datetime.utcnow().isoformat(),
                    },
                )
            else:
                templates = request.app.state.templates
                return templates.TemplateResponse(
                    request=request,
                    name="blocked.html",
                    context={
                        "client_ip": client_ip,
                        "timestamp": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                    },
                    status_code=403,
                )

        # ── 2. PROCESS ALLOWED REQUEST ──────────────────────────────
        response = await call_next(request)

        # ── 3. TELEMETRY LOGGING (If not already logged explicitly) ─
        if not getattr(request.state, "custom_telemetry_logged", False):
            path = request.url.path
            is_probe = any(p in path.lower() for p in ("/.env", "/phpmyadmin", "/backup", "/wp-admin", "/actuator", "/config.json"))
            
            if is_probe or response.status_code == 404:
                asyncio.create_task(
                    self.send_telemetry({
                        "source_ip": client_ip,
                        "source_port": client_port,
                        "dest_ip": request.url.hostname or "127.0.0.1",
                        "dest_port": request.url.port or PORT,
                        "protocol": "TCP",
                        "event_type": "CONNECTION",
                        "user": "-",
                        "status": "REJECTED" if response.status_code in (404, 403) else "OPEN",
                        "bytes_transferred": 64,
                        "details": f"Web probe reconnaissance targeting sensitive path: {path}",
                        "label": "PortScan" if is_probe else "BENIGN",
                    })
                )

        return response


# Helper function for routes to dispatch high-priority custom security events
async def log_security_event(
    request: Request,
    event_type: str,
    user: str = "-",
    status: str = "SUCCESS",
    bytes_transferred: int = 128,
    details: str = "",
    label: str = "BENIGN",
    dest_port: int | None = None,
) -> None:
    """Dispatches a custom security event from route handlers to CyberDefense SOC."""
    request.state.custom_telemetry_logged = True

    client_ip = request.headers.get("x-forwarded-for")
    if client_ip:
        client_ip = client_ip.split(",")[0].strip()
    else:
        client_ip = request.client.host if request.client else "127.0.0.1"

    client_port = request.client.port if request.client else 0

    event_payload = {
        "source_ip": client_ip,
        "source_port": client_port,
        "dest_ip": request.url.hostname or "127.0.0.1",
        "dest_port": dest_port or request.url.port or PORT,
        "protocol": "TCP",
        "event_type": event_type,
        "user": user,
        "status": status,
        "bytes_transferred": bytes_transferred,
        "details": details,
        "label": label,
    }

    try:
        async with httpx.AsyncClient(timeout=1.0) as client:
            await client.post(f"{SOC_URL}/api/telemetry/event", json=event_payload)
    except Exception as e:
        logger.debug(f"Failed to push custom telemetry event: {e}")
