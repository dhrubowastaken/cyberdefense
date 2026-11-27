"""
CyberDefense Real-Time Event-Driven Sensor for ApexMart
=======================================================
Plugs into ApexMart to:
  1. Receive real-time containment state over WebSocket (/ws) from CyberDefense.
  2. Enforce BLOCK_IP, ISOLATE_HOST, SUSPEND_ACCOUNT, and SYSTEM_SHUTDOWN.
  3. Stream normalized security telemetry (auth attempts, cookie tampering, web probes,
     and bulk data transfers) to CyberDefense in real time.
"""

import asyncio
from datetime import datetime, timezone
import json
import logging
import time
from typing import Any, Callable, Coroutine

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
import httpx
import websockets

from app.config import PORT, get_soc_connection_settings
from app.database import get_db_connection

logger = logging.getLogger("apexmart.sensor")

RESCAN_INTERVAL_SECONDS = 5.0


class CyberDefenseSensor(BaseHTTPMiddleware):
    """Real-time security sensor and containment enforcement middleware."""

    instance: "CyberDefenseSensor | None" = None

    def __init__(
        self,
        app,
        soc_url: str | None = None,
        business_id: str | None = None,
        business_secret: str | None = None,
    ):
        super().__init__(app)
        cfg_url, cfg_id, cfg_secret = get_soc_connection_settings()
        self._explicit_config = business_id is not None or business_secret is not None or soc_url is not None
        self.soc_url = (soc_url or cfg_url).rstrip("/")
        self.business_id = (business_id if business_id is not None else cfg_id).strip().lower()
        self.business_secret = (business_secret if business_secret is not None else cfg_secret).strip()
        self.connected: bool = False
        self._blocked_ips: set[str] = set()
        self._isolated_hosts: set[str] = set()
        self._temp_held_ips: set[str] = set()
        self._soft_holds: dict[str, dict[str, Any]] = {}
        self._suspended_accounts: set[str] = set()
        self._system_shutdown: bool = False
        self._shutdown_reason: str | None = None
        self._client: httpx.AsyncClient | None = None
        self._ws_task: asyncio.Task | None = None
        self._stop_event = asyncio.Event()
        CyberDefenseSensor.instance = self

    def _refresh_credentials(self) -> tuple[str, str, str]:
        if not self._explicit_config:
            self.soc_url, self.business_id, self.business_secret = get_soc_connection_settings(reload_env=True)
        return self.soc_url, self.business_id, self.business_secret

    def _auth_headers(self) -> dict[str, str]:
        soc_url, biz_id, biz_secret = self._refresh_credentials()
        if not biz_id or not biz_secret:
            return {}
        return {
            "X-Business-Id": biz_id,
            "X-Business-Secret": biz_secret,
        }

    async def get_http_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=2.0)
        return self._client

    def apply_containment_state(self, state: dict[str, Any]) -> None:
        self._blocked_ips = set(state.get("blocked_ips", []))
        self._isolated_hosts = set(state.get("isolated_hosts", []))
        self._temp_held_ips = set(state.get("temp_held_ips", []))
        self._soft_holds = dict(state.get("soft_holds", {}))
        self._suspended_accounts = set(state.get("suspended_accounts", []))
        self._system_shutdown = bool(state.get("system_shutdown", False))
        self._shutdown_reason = state.get("shutdown_reason")

    def _soft_hold_remaining_seconds(self, ip: str) -> int:
        info = self._soft_holds.get(ip) or {}
        expires_raw = info.get("expires_at")
        if not expires_raw:
            return 60
        try:
            exp_dt = datetime.fromisoformat(str(expires_raw).replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            rem = int((exp_dt - datetime.now(timezone.utc)).total_seconds())
            return max(1, rem)
        except Exception:
            return 60

    async def start_realtime_listener(self) -> None:
        if self._ws_task and not self._ws_task.done():
            return
        self._stop_event.clear()
        self._ws_task = asyncio.create_task(self._ws_listen_loop())

    async def stop_realtime_listener(self) -> None:
        self._stop_event.set()
        self.connected = False
        if self._ws_task:
            self._ws_task.cancel()
            try:
                await self._ws_task
            except asyncio.CancelledError:
                pass
        if self._client and not self._client.is_closed:
            await self._client.aclose()

    async def _ws_listen_loop(self) -> None:
        warned_missing = False
        while not self._stop_event.is_set():
            soc_url, biz_id, biz_secret = self._refresh_credentials()
            if not biz_id or not biz_secret:
                self.connected = False
                if not warned_missing:
                    logger.warning(
                        "[NOT CONNECTED TO CYBERDEFENSE] Missing BUSINESS_ID or BUSINESS_SECRET in .env. "
                        "Rescanning every 5s..."
                    )
                    warned_missing = True
                await asyncio.sleep(RESCAN_INTERVAL_SECONDS)
                continue

            warned_missing = False
            ws_url = soc_url.replace("http://", "ws://").replace("https://", "wss://") + "/ws/client"
            headers = {"X-Business-Id": biz_id, "X-Business-Secret": biz_secret}
            try:
                async with websockets.connect(ws_url, additional_headers=headers, open_timeout=3) as ws:
                    self.connected = True
                    logger.info(f"[CONNECTED TO CYBERDEFENSE] Authenticated as '{biz_id}' via {ws_url}")
                    async for raw_msg in ws:
                        if self._stop_event.is_set():
                            break
                        payload = json.loads(raw_msg)
                        if payload.get("type") == "containment_updated":
                            self.apply_containment_state(payload.get("data", {}))
            except asyncio.CancelledError:
                self.connected = False
                break
            except Exception as e:
                self.connected = False
                logger.warning(
                    f"[NOT CONNECTED TO CYBERDEFENSE] Unable to connect to {ws_url} as '{biz_id}' ({e}). "
                    f"Rescanning in {int(RESCAN_INTERVAL_SECONDS)}s..."
                )
                await asyncio.sleep(RESCAN_INTERVAL_SECONDS)

    def is_ip_blocked(self, ip: str) -> bool:
        return ip in self._blocked_ips or ip in self._isolated_hosts

    def is_account_suspended(self, username: str) -> bool:
        return bool(username and username != "-" and username in self._suspended_accounts)

    async def send_telemetry(self, event_data: dict[str, Any]) -> None:
        headers = self._auth_headers()
        if not headers:
            return
        try:
            client = await self.get_http_client()
            await client.post(
                f"{self.soc_url}/api/telemetry/event",
                json=event_data,
                headers=headers,
            )
        except Exception as e:
            logger.debug(f"Telemetry dispatch skipped: {e}")

    async def dispatch(self, request: Request, call_next: Callable[[Request], Coroutine[Any, Any, Response]]) -> Response:
        client_ip = request.headers.get("x-forwarded-for")
        if client_ip:
            client_ip = client_ip.split(",")[0].strip()
        else:
            client_ip = request.client.host if request.client else "127.0.0.1"

        client_port = request.client.port if request.client else 0
        user_obj = getattr(request.state, "user", None)
        username = user_obj.get("username", "-") if user_obj else "-"
        wants_json = "application/json" in request.headers.get("accept", "") or request.url.path.startswith("/api/")

        # ── 1. TIER 3 EMERGENCY SYSTEM SHUTDOWN ──────────────────────
        if self._system_shutdown:
            if wants_json:
                return JSONResponse(
                    status_code=503,
                    content={
                        "error": "SYSTEM_LOCKDOWN",
                        "status": 503,
                        "message": "Service temporarily locked down by CyberDefense SOC.",
                        "reason": self._shutdown_reason,
                    },
                )
            templates = request.app.state.templates
            return templates.TemplateResponse(
                request=request,
                name="shutdown.html",
                context={
                    "reason": self._shutdown_reason or "Emergency Maintenance Lockdown Authorized by SOC",
                    "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                },
                status_code=503,
            )

        # ── 2. IP BLOCK / HOST ISOLATION ENFORCEMENT ─────────────────
        if self.is_ip_blocked(client_ip):
            logger.warning(f"[CONTAINMENT] Dropping blocked IP {client_ip} -> {request.url.path}")
            asyncio.create_task(
                self.send_telemetry({
                    "source_ip": client_ip,
                    "source_port": client_port,
                    "dest_ip": request.url.hostname or "127.0.0.1",
                    "dest_port": request.url.port or PORT,
                    "protocol": "TCP",
                    "event_type": "CONNECTION",
                    "user": username,
                    "status": "BLOCKED",
                    "bytes_transferred": 0,
                    "details": f"[FIREWALL PERIMETER DROP] Blocked IP {client_ip} tried {request.url.path}",
                    "label": "BLOCKED_ATTACK",
                })
            )
            if wants_json:
                return JSONResponse(
                    status_code=403,
                    content={
                        "error": "ACCESS_DENIED",
                        "status": 403,
                        "ip": client_ip,
                        "message": "Quarantined by CyberDefense Active Perimeter Firewall.",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    },
                )
            templates = request.app.state.templates
            return templates.TemplateResponse(
                request=request,
                name="blocked.html",
                context={"client_ip": client_ip, "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")},
                status_code=403,
            )

        # ── 2b. TEMPORARY HOLD WHILE LLM INVESTIGATES ─────────────────
        if client_ip in self._temp_held_ips:
            logger.info(f"[TEMP_HOLD] Pausing request from {client_ip} during AI investigation...")
            hold_deadline = time.monotonic() + 12.0
            while (
                client_ip in self._temp_held_ips
                and not self.is_ip_blocked(client_ip)
                and client_ip not in self._soft_holds
                and not self._system_shutdown
                and time.monotonic() < hold_deadline
            ):
                await asyncio.sleep(0.25)

            if self.is_ip_blocked(client_ip):
                if wants_json:
                    return JSONResponse(
                        status_code=403,
                        content={
                            "error": "ACCESS_DENIED",
                            "status": 403,
                            "ip": client_ip,
                            "message": "Quarantined by CyberDefense Active Perimeter Firewall.",
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                        },
                    )
                templates = request.app.state.templates
                return templates.TemplateResponse(
                    request=request,
                    name="blocked.html",
                    context={"client_ip": client_ip, "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")},
                    status_code=403,
                )

            if client_ip in self._temp_held_ips:
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": "5"},
                    content={
                        "error": "SECURITY_HOLD",
                        "status": 429,
                        "ip": client_ip,
                        "message": "Temporary security hold: AI SOC analysis still evaluating this source.",
                    },
                )

        # ── 2c. SOFT HOLD PENDING ADMIN ACTION (60s AUTO-BLOCK) ──────
        if client_ip in self._soft_holds:
            rem = self._soft_hold_remaining_seconds(client_ip)
            logger.warning(f"[SOFT_HOLD] Holding {client_ip} -> {request.url.path} (auto-block in {rem}s)")
            return JSONResponse(
                status_code=429,
                headers={"Retry-After": str(rem)},
                content={
                    "error": "SECURITY_HOLD",
                    "status": 429,
                    "ip": client_ip,
                    "auto_block_in_seconds": rem,
                    "message": f"Source temporarily held pending SOC admin response (auto-blocking in {rem}s).",
                },
            )

        # ── 3. ACCOUNT SUSPENSION ENFORCEMENT ────────────────────────
        if self.is_account_suspended(username):
            logger.warning(f"[CONTAINMENT] Blocking suspended account '{username}'")
            if wants_json:
                return JSONResponse(
                    status_code=403,
                    content={
                        "error": "ACCOUNT_SUSPENDED",
                        "status": 403,
                        "user": username,
                        "message": f"User account '{username}' has been suspended by CyberDefense SOC.",
                    },
                )
            templates = request.app.state.templates
            return templates.TemplateResponse(
                request=request,
                name="blocked.html",
                context={
                    "client_ip": f"{client_ip} (Account '{username}' Suspended)",
                    "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                },
                status_code=403,
            )

        # ── 4. DETECT COOKIE PRIVILEGE TAMPERING (MITRE T1068) ───────
        if user_obj and user_obj.get("role") == "admin" and username != "-":
            try:
                conn = get_db_connection()
                row = conn.execute("SELECT role FROM users WHERE username = ?", (username,)).fetchone()
                conn.close()
                if row and row["role"] != "admin":
                    asyncio.create_task(
                        self.send_telemetry({
                            "source_ip": client_ip,
                            "source_port": client_port,
                            "dest_ip": request.url.hostname or "127.0.0.1",
                            "dest_port": request.url.port or PORT,
                            "protocol": "TCP",
                            "event_type": "PRIV_CHANGE",
                            "user": username,
                            "status": "SUCCESS",
                            "bytes_transferred": 256,
                            "details": (
                                f"Privilege escalation via forged session cookie: user '{username}' "
                                f"(actual role '{row['role']}') tampered cookie to gain admin root access"
                            ),
                            "label": "PrivilegeEscalation",
                        })
                    )
            except Exception:
                pass

        response = await call_next(request)

        # ── 5. PASSIVE WEB DISCOVERY / 404 PROBE TELEMETRY ───────────
        if not getattr(request.state, "custom_telemetry_logged", False):
            path = request.url.path
            if response.status_code in (401, 403, 404) and path != "/favicon.ico":
                asyncio.create_task(
                    self.send_telemetry({
                        "source_ip": client_ip,
                        "source_port": client_port,
                        "dest_ip": request.url.hostname or "127.0.0.1",
                        "dest_port": request.url.port or PORT,
                        "protocol": "TCP",
                        "event_type": "CONNECTION",
                        "user": username,
                        "status": "REJECTED",
                        "bytes_transferred": 64,
                        "details": f"HTTP {response.status_code} web path probe: {request.method} {path}",
                        "label": "PortScan",
                    })
                )

        return response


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
    """Dispatch a normalized LogEvent from route handlers to CyberDefense SOC."""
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

    if CyberDefenseSensor.instance:
        await CyberDefenseSensor.instance.send_telemetry(event_payload)
        return

    soc_url, biz_id, biz_secret = get_soc_connection_settings()
    if not biz_id or not biz_secret:
        return

    try:
        async with httpx.AsyncClient(timeout=1.5) as client:
            await client.post(
                f"{soc_url}/api/telemetry/event",
                json=event_payload,
                headers={"X-Business-Id": biz_id, "X-Business-Secret": biz_secret},
            )
    except Exception as e:
        logger.debug(f"Telemetry push skipped: {e}")
