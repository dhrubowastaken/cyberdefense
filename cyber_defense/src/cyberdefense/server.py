"""
CyberDefense Multi-Tenant SOC Web Server & Security API
=======================================================
Network-hosted FastAPI server supporting:
  - Salted PBKDF2 admin authentication & signed session cookies
  - Many-to-many Admin <-> Business authorization & access management
  - Authenticated client telemetry ingestion (/api/telemetry/event)
  - Isolated per-business SOC workspaces & live WebSocket channels:
      * /ws/client    (authenticated business sensor containment push)
      * /ws/dashboard (authenticated admin real-time SOC feed scoped by access)
"""

from contextlib import asynccontextmanager
import json
import logging
from pathlib import Path
from typing import Any

from fastapi import (
    APIRouter,
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from cyberdefense.auth import auth_store
from cyberdefense.config import settings
from cyberdefense.main import TenantWorkspace, workspace_manager
from cyberdefense.models import ActionType, EntityStatus, LogEvent

logger = logging.getLogger("cyberdefense.server")

SESSION_COOKIE_NAME = "cyberdefense_session"


# ══════════════════════════════════════════════════════════════════
# 1. MULTI-TENANT WEBSOCKET CONNECTION MANAGER
# ══════════════════════════════════════════════════════════════════

class ConnectionManager:
    """Manages scoped WebSocket connections for business sensors and SOC admins."""

    def __init__(self):
        self.client_sockets: dict[str, set[WebSocket]] = {}
        self.dashboard_sockets: dict[WebSocket, dict[str, Any]] = {}
        self._wired_workspaces: set[str] = set()

    def attach_workspace(self, workspace: TenantWorkspace) -> None:
        """Subscribe once to a TenantWorkspace's EventBus to stream scoped events."""
        bid = workspace.business_id
        if bid in self._wired_workspaces:
            return
        self._wired_workspaces.add(bid)

        async def on_log(event_data):
            await self.broadcast_to_admins(bid, "log_event", event_data)

        async def on_alert_gen(alert):
            await self.broadcast_to_admins(bid, "alert_generated", alert.model_dump())

        async def on_alert_inv(alert):
            await self.broadcast_to_admins(bid, "alert_investigated", alert.model_dump())

        async def on_action_exec(result):
            await self.broadcast_to_admins(bid, "action_executed", result.model_dump())

        async def on_agent_msg(msg_data):
            await self.broadcast_to_admins(bid, "agent_message", msg_data)

        async def on_containment(state_data):
            await self.push_to_business_clients(bid, "containment_updated", state_data)
            await self.broadcast_to_admins(bid, "containment_updated", state_data)

        workspace.bus.subscribe("log_event", on_log)
        workspace.bus.subscribe("alert_generated", on_alert_gen)
        workspace.bus.subscribe("alert_investigated", on_alert_inv)
        workspace.bus.subscribe("action_executed", on_action_exec)
        workspace.bus.subscribe("agent_message", on_agent_msg)
        workspace.bus.subscribe("containment_updated", on_containment)

    def is_business_connected(self, business_id: str) -> bool:
        return bool(self.client_sockets.get(business_id))

    def connected_business_ids(self) -> list[str]:
        return [bid for bid, sockets in self.client_sockets.items() if sockets]

    async def connect_client(self, websocket: WebSocket, workspace: TenantWorkspace) -> None:
        bid = workspace.business_id
        self.attach_workspace(workspace)
        await websocket.accept()

        sockets = self.client_sockets.setdefault(bid, set())
        was_offline = len(sockets) == 0
        sockets.add(websocket)
        logger.info(f"[{bid}] Client sensor WebSocket connected (active={len(sockets)}).")

        # Immediately push active containment rules to the connected business
        try:
            await websocket.send_text(
                json.dumps(
                    {
                        "type": "containment_updated",
                        "business_id": bid,
                        "data": workspace.firewall.get_containment_state(),
                    },
                    default=str,
                )
            )
        except Exception:
            pass

        if was_offline:
            await self.broadcast_to_admins(
                bid,
                "client_status_changed",
                {"business_id": bid, "business_name": workspace.business_name, "connected": True},
            )

    async def disconnect_client(self, websocket: WebSocket, business_id: str, business_name: str = "") -> None:
        sockets = self.client_sockets.get(business_id)
        if not sockets:
            return
        sockets.discard(websocket)
        if len(sockets) == 0:
            self.client_sockets.pop(business_id, None)
            logger.info(f"[{business_id}] All client sensor WebSockets disconnected (OFFLINE).")
            await self.broadcast_to_admins(
                business_id,
                "client_status_changed",
                {"business_id": business_id, "business_name": business_name or business_id, "connected": False},
            )

    async def connect_dashboard(self, websocket: WebSocket, admin: dict[str, Any]) -> None:
        await websocket.accept()
        self.dashboard_sockets[websocket] = admin
        logger.info(f"Dashboard WebSocket connected for admin '{admin['username']}'.")

    def disconnect_dashboard(self, websocket: WebSocket) -> None:
        self.dashboard_sockets.pop(websocket, None)

    async def push_to_business_clients(self, business_id: str, message_type: str, data: Any) -> None:
        sockets = list(self.client_sockets.get(business_id, set()))
        if not sockets:
            return
        payload = json.dumps({"type": message_type, "business_id": business_id, "data": data}, default=str)
        stale: list[WebSocket] = []
        for ws in sockets:
            try:
                await ws.send_text(payload)
            except Exception:
                stale.append(ws)
        for ws in stale:
            await self.disconnect_client(ws, business_id)

    async def broadcast_to_admins(self, business_id: str, message_type: str, data: Any) -> None:
        if not self.dashboard_sockets:
            return
        payload = json.dumps({"type": message_type, "business_id": business_id, "data": data}, default=str)
        stale: list[WebSocket] = []
        for ws, admin in list(self.dashboard_sockets.items()):
            if not auth_store.admin_has_business_access(admin["id"], business_id):
                continue
            try:
                await ws.send_text(payload)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self.disconnect_dashboard(ws)

    def reset_connections(self) -> None:
        self.client_sockets.clear()
        self.dashboard_sockets.clear()
        self._wired_workspaces.clear()


ws_manager = ConnectionManager()
workspace_manager.on_workspace_created(ws_manager.attach_workspace)


# ══════════════════════════════════════════════════════════════════
# 2. AUTHENTICATION & AUTHORIZATION DEPENDENCIES
# ══════════════════════════════════════════════════════════════════

def _extract_token_from_request(request: Request) -> str | None:
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        return cookie_token
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return None


def get_current_admin(request: Request) -> dict[str, Any]:
    token = _extract_token_from_request(request)
    admin = auth_store.verify_session_token(token)
    if not admin:
        raise HTTPException(status_code=401, detail="Authentication required")
    return admin


def get_authorized_workspace(business_id: str, admin: dict[str, Any]) -> TenantWorkspace:
    clean_id = business_id.strip().lower()
    if not auth_store.admin_has_business_access(admin["id"], clean_id):
        raise HTTPException(
            status_code=403,
            detail=f"Admin '{admin['username']}' does not have access to business '{clean_id}'",
        )
    businesses = {b["id"]: b["name"] for b in auth_store.list_admin_businesses(admin["id"])}
    return workspace_manager.get_workspace(clean_id, business_name=businesses.get(clean_id, clean_id))


def require_business_client(
    x_business_id: str | None = Header(default=None),
    x_business_secret: str | None = Header(default=None),
) -> dict[str, Any]:
    biz = auth_store.authenticate_business(x_business_id, x_business_secret)
    if not biz:
        raise HTTPException(status_code=401, detail="Invalid or missing business credentials")
    return biz


# ══════════════════════════════════════════════════════════════════
# 3. REST API ROUTER
# ══════════════════════════════════════════════════════════════════

router = APIRouter(prefix="/api")


# ── Admin Auth & Many-to-Many Access Control ────────────────────

class LoginPayload(BaseModel):
    username: str
    password: str


class CreateScopedAdminPayload(BaseModel):
    username: str
    password: str
    display_name: str = ""


class AccessGrantPayload(BaseModel):
    username: str
    business_id: str


@router.post("/auth/login")
async def login_admin(payload: LoginPayload, response: Response) -> dict[str, Any]:
    admin = auth_store.authenticate_admin(payload.username, payload.password)
    if not admin:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = auth_store.create_session_token(admin["id"], admin["username"])
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=86400,
    )
    return {"admin": admin, "token": token}


@router.post("/auth/logout")
async def logout_admin(response: Response) -> dict[str, str]:
    response.delete_cookie(SESSION_COOKIE_NAME)
    return {"status": "LOGGED_OUT"}


@router.get("/auth/me")
async def get_authenticated_admin(admin: dict[str, Any] = Depends(get_current_admin)) -> dict[str, Any]:
    return {"admin": admin}


@router.get("/admin/access")
async def get_access_matrix(admin: dict[str, Any] = Depends(get_current_admin)) -> dict[str, Any]:
    matrix = auth_store.list_access_matrix(admin["id"])
    visible_admins: dict[str, dict[str, Any]] = {}
    for biz in matrix:
        for entry in biz.get("admins", []):
            visible_admins[entry["username"]] = entry
    return {
        "admins": sorted(visible_admins.values(), key=lambda a: a["username"]),
        "matrix": matrix,
    }


@router.post("/clients/{business_id}/admins", status_code=201)
async def create_business_admin(
    business_id: str,
    payload: CreateScopedAdminPayload,
    admin: dict[str, Any] = Depends(get_current_admin),
) -> dict[str, Any]:
    """Create a new Admin credential scoped strictly to one business this admin already manages."""
    clean_id = business_id.strip().lower()
    if not auth_store.admin_has_business_access(admin["id"], clean_id):
        raise HTTPException(status_code=403, detail=f"You do not manage business '{clean_id}'")
    try:
        return auth_store.create_admin_for_business(
            username=payload.username,
            password=payload.password,
            business_id=clean_id,
            display_name=payload.display_name,
        )
    except (ValueError, KeyError) as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.post("/admin/access/grant")
async def grant_business_access(
    payload: AccessGrantPayload,
    admin: dict[str, Any] = Depends(get_current_admin),
) -> dict[str, Any]:
    if not auth_store.admin_has_business_access(admin["id"], payload.business_id):
        raise HTTPException(status_code=403, detail="You do not manage this business")
    try:
        entry = auth_store.grant_access(payload.username, payload.business_id)
        return {"status": "GRANTED", **entry}
    except KeyError as err:
        raise HTTPException(status_code=404, detail=str(err))


@router.post("/admin/access/revoke")
async def revoke_business_access(
    payload: AccessGrantPayload,
    admin: dict[str, Any] = Depends(get_current_admin),
) -> dict[str, Any]:
    if not auth_store.admin_has_business_access(admin["id"], payload.business_id):
        raise HTTPException(status_code=403, detail="You do not manage this business")
    try:
        removed = auth_store.revoke_access(payload.username, payload.business_id)
        if not removed:
            raise HTTPException(status_code=404, detail="Access entry not found")
        return {"status": "REVOKED", "username": payload.username, "business_id": payload.business_id}
    except KeyError as err:
        raise HTTPException(status_code=404, detail=str(err))


# ── Connected Clients Overview ──────────────────────────────────

@router.get("/clients")
async def list_authorized_clients(admin: dict[str, Any] = Depends(get_current_admin)) -> dict[str, Any]:
    """List businesses accessible to this admin along with live connection status."""
    businesses = auth_store.list_admin_businesses(admin["id"])
    clients = []
    for biz in businesses:
        bid = biz["id"]
        ws = workspace_manager.get_workspace(bid, biz["name"])
        alerts = ws.alert_queue.get_all_alerts()
        clients.append({
            "id": bid,
            "name": biz["name"],
            "connected": ws_manager.is_business_connected(bid),
            "system_shutdown": ws.firewall.is_system_shutdown(),
            "total_alerts": len(alerts),
            "critical_alerts": sum(1 for a in alerts if a.severity.value == "CRITICAL"),
            "active_rules": len(ws.firewall.get_active_rules()),
        })

    connected_count = sum(1 for c in clients if c["connected"])
    return {
        "clients": clients,
        "connected_count": connected_count,
    }


# ── Scoped Per-Client SOC Endpoints ─────────────────────────────

@router.get("/clients/{business_id}/status")
async def get_client_status(
    business_id: str,
    admin: dict[str, Any] = Depends(get_current_admin),
) -> dict[str, Any]:
    ws = get_authorized_workspace(business_id, admin)
    alerts = ws.alert_queue.get_all_alerts()
    active_rules = ws.firewall.get_active_rules()
    high_risk_entities = ws.behavior_agent.get_high_risk_entities()

    return {
        "business_id": ws.business_id,
        "business_name": ws.business_name,
        "connected": ws_manager.is_business_connected(ws.business_id),
        "status": "LOCKDOWN" if ws.firewall.is_system_shutdown() else "OPERATIONAL",
        "system_shutdown": ws.firewall.is_system_shutdown(),
        "llm_provider": settings.llm.provider,
        "agents_active": 5,
        "total_alerts": len(alerts),
        "critical_alerts": sum(1 for a in alerts if a.severity.value == "CRITICAL"),
        "high_alerts": sum(1 for a in alerts if a.severity.value == "HIGH"),
        "actioned_alerts": sum(1 for a in alerts if a.status.value in ("ACTIONED", "RESOLVED")),
        "active_firewall_rules": len(active_rules),
        "high_risk_entities": len(high_risk_entities),
    }


@router.get("/clients/{business_id}/alerts")
async def list_client_alerts(
    business_id: str,
    admin: dict[str, Any] = Depends(get_current_admin),
) -> list[dict[str, Any]]:
    ws = get_authorized_workspace(business_id, admin)
    return [a.model_dump() for a in ws.alert_queue.get_all_alerts()]


@router.get("/clients/{business_id}/alerts/{alert_id}")
async def get_client_alert_detail(
    business_id: str,
    alert_id: str,
    admin: dict[str, Any] = Depends(get_current_admin),
) -> dict[str, Any]:
    ws = get_authorized_workspace(business_id, admin)
    alert = ws.alert_queue.get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert.model_dump()


class ActionPayload(BaseModel):
    action_type: str
    target: str | None = None
    reason: str = ""
    is_override: bool = False
    confirmed_high_impact: bool = False


@router.post("/clients/{business_id}/alerts/{alert_id}/action")
async def execute_client_alert_action(
    business_id: str,
    alert_id: str,
    payload: ActionPayload,
    admin: dict[str, Any] = Depends(get_current_admin),
) -> dict[str, Any]:
    ws = get_authorized_workspace(business_id, admin)
    try:
        res = await ws.alert_queue.take_action(
            alert_id=alert_id,
            action_type=payload.action_type,
            target=payload.target,
            reason=payload.reason,
            admin_user=admin["username"],
            is_override=payload.is_override,
            confirmed_high_impact=payload.confirmed_high_impact,
        )

        act_str = payload.action_type.strip().upper()
        resolved_target = res["result"]["target"]
        if act_str == ActionType.ISOLATE_HOST.value:
            ws.behavior_agent.mark_entity_status(resolved_target, EntityStatus.ISOLATED, payload.reason)
        elif act_str == ActionType.SUSPEND_ACCOUNT.value:
            ws.behavior_agent.mark_entity_status(resolved_target, EntityStatus.SUSPENDED, payload.reason)

        return res
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except PermissionError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/clients/{business_id}/agents/activity")
async def get_client_agents_activity(
    business_id: str,
    admin: dict[str, Any] = Depends(get_current_admin),
) -> dict[str, Any]:
    ws = get_authorized_workspace(business_id, admin)
    return {
        "agents": [
            {"name": "DetectiveAgent", "role": "Log & Network Threat Detection", "status": "ACTIVE"},
            {"name": "BehaviorAgent", "role": "User & Entity Behavior Analytics (UEBA)", "status": "ACTIVE"},
            {"name": "ThreatIntelAgent", "role": "Threat Intelligence & Asset Inventory", "status": "ACTIVE"},
            {"name": "ResponderAgent", "role": "Tiered Response & Action Planner", "status": "ACTIVE"},
            {"name": "SupervisorAgent", "role": f"Coordinator AI ({settings.llm.provider})", "status": "ACTIVE"},
        ],
        "messages": ws.supervisor_agent.get_recent_agent_messages(limit=30),
    }


@router.get("/clients/{business_id}/entities")
async def list_client_tracked_entities(
    business_id: str,
    admin: dict[str, Any] = Depends(get_current_admin),
) -> list[dict[str, Any]]:
    ws = get_authorized_workspace(business_id, admin)
    return [e.model_dump() for e in ws.behavior_agent.get_all_entities()]


@router.get("/clients/{business_id}/containment/state")
async def get_client_containment_state(
    business_id: str,
    admin: dict[str, Any] = Depends(get_current_admin),
) -> dict[str, Any]:
    ws = get_authorized_workspace(business_id, admin)
    return ws.firewall.get_containment_state()


@router.post("/clients/{business_id}/containment/restore-system")
async def restore_client_system(
    business_id: str,
    admin: dict[str, Any] = Depends(get_current_admin),
) -> dict[str, Any]:
    ws = get_authorized_workspace(business_id, admin)
    if not ws.firewall.restore_system():
        raise HTTPException(status_code=404, detail="System is not currently in lockdown")
    await ws.bus.publish("containment_updated", ws.firewall.get_containment_state())
    return {"status": "RESTORED", "message": "Emergency lockdown lifted."}


@router.get("/clients/{business_id}/firewall/rules")
async def list_client_firewall_rules(
    business_id: str,
    admin: dict[str, Any] = Depends(get_current_admin),
) -> list[dict[str, Any]]:
    ws = get_authorized_workspace(business_id, admin)
    return ws.firewall.get_active_rules()


@router.post("/clients/{business_id}/firewall/unblock/{ip}")
async def unblock_client_ip(
    business_id: str,
    ip: str,
    admin: dict[str, Any] = Depends(get_current_admin),
) -> dict[str, Any]:
    ws = get_authorized_workspace(business_id, admin)
    if not ws.firewall.unblock_ip(ip):
        raise HTTPException(status_code=404, detail="IP address is not currently blocked or held")
    await ws.bus.publish("containment_updated", ws.firewall.get_containment_state())
    return {"status": "SUCCESS", "message": f"IP {ip} unblocked successfully"}


@router.post("/clients/{business_id}/containment/release-hold/{ip}")
async def release_client_hold(
    business_id: str,
    ip: str,
    admin: dict[str, Any] = Depends(get_current_admin),
) -> dict[str, Any]:
    ws = get_authorized_workspace(business_id, admin)
    released = ws.firewall.clear_holds_for_ip(ip)
    for alert in ws.alert_queue.get_all_alerts():
        if alert.source_ip == ip and alert.auto_block_at is not None:
            alert.auto_block_at = None
            task = ws._escalation_tasks.pop(alert.id, None)
            if task and not task.done():
                task.cancel()
    if not released:
        raise HTTPException(status_code=404, detail="IP address is not currently under security hold")
    await ws.bus.publish("containment_updated", ws.firewall.get_containment_state())
    return {"status": "RELEASED", "message": f"Security hold released for {ip}"}


@router.post("/clients/{business_id}/accounts/unsuspend/{username}")
async def unsuspend_client_account(
    business_id: str,
    username: str,
    admin: dict[str, Any] = Depends(get_current_admin),
) -> dict[str, Any]:
    ws = get_authorized_workspace(business_id, admin)
    if not ws.firewall.unsuspend_account(username):
        raise HTTPException(status_code=404, detail="User account is not suspended")
    ws.behavior_agent.mark_entity_status(username, EntityStatus.HEALTHY, "Account restored by admin")
    await ws.bus.publish("containment_updated", ws.firewall.get_containment_state())
    return {"status": "SUCCESS", "message": f"Account '{username}' unsuspended"}


@router.get("/clients/{business_id}/audit")
async def get_client_audit_trail(
    business_id: str,
    admin: dict[str, Any] = Depends(get_current_admin),
) -> list[dict[str, Any]]:
    ws = get_authorized_workspace(business_id, admin)
    return ws.audit_logger.get_recent_entries()


@router.post("/clients/{business_id}/reset")
async def reset_client_workspace(
    business_id: str,
    admin: dict[str, Any] = Depends(get_current_admin),
) -> dict[str, str]:
    ws = get_authorized_workspace(business_id, admin)
    ws.reset_state()
    await ws.bus.publish("containment_updated", ws.firewall.get_containment_state())
    return {"status": "RESET_COMPLETE"}


# ── Authenticated Business Telemetry Ingestion ──────────────────

@router.post("/telemetry/event")
async def ingest_telemetry_event(
    event: LogEvent,
    business: dict[str, Any] = Depends(require_business_client),
) -> dict[str, Any]:
    """Authenticated live telemetry endpoint scoped to the sending business."""
    ws = workspace_manager.get_workspace(business["id"], business["name"])
    await ws.dispatch_event(event)
    return {"status": "INGESTED", "business_id": business["id"], "event_id": event.id}


# ══════════════════════════════════════════════════════════════════
# 4. FASTAPI APPLICATION FACTORY
# ══════════════════════════════════════════════════════════════════

@asynccontextmanager
async def lifespan(app: FastAPI):
    from cyberdefense.config import setup_logging
    setup_logging(settings)
    auth_store.init_db()
    logger.info("Starting CyberDefense Multi-Tenant Network SOC Server...")
    yield
    logger.info("Shutting down CyberDefense SOC Server...")


def create_app() -> FastAPI:
    app = FastAPI(
        title="CyberDefense Multi-Tenant SOC",
        description="Network-Hosted Multi-Tenant Threat Detection & Tiered Response Platform",
        version="0.3.0",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(router)

    @app.get("/health")
    async def healthcheck():
        return {
            "status": "ok",
            "service": "cyberdefense",
            "agents": 5,
            "connected_clients": ws_manager.connected_business_ids(),
        }

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon():
        return Response(status_code=204)

    @app.websocket("/ws/client")
    async def client_websocket_endpoint(websocket: WebSocket):
        business_id = websocket.headers.get("x-business-id")
        business_secret = websocket.headers.get("x-business-secret")
        biz = auth_store.authenticate_business(business_id, business_secret)
        if not biz:
            await websocket.close(code=4401, reason="Unauthorized business credentials")
            return

        workspace = workspace_manager.get_workspace(biz["id"], biz["name"])
        await ws_manager.connect_client(websocket, workspace)
        try:
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            await ws_manager.disconnect_client(websocket, biz["id"], biz["name"])
        except Exception:
            await ws_manager.disconnect_client(websocket, biz["id"], biz["name"])

    @app.websocket("/ws/dashboard")
    async def dashboard_websocket_endpoint(websocket: WebSocket):
        token = websocket.cookies.get(SESSION_COOKIE_NAME)
        if not token:
            auth_hdr = websocket.headers.get("authorization", "")
            if auth_hdr.lower().startswith("bearer "):
                token = auth_hdr[7:].strip()

        admin = auth_store.verify_session_token(token)
        if not admin:
            await websocket.close(code=4401, reason="Unauthorized admin session")
            return

        await ws_manager.connect_dashboard(websocket, admin)
        try:
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            ws_manager.disconnect_dashboard(websocket)
        except Exception:
            ws_manager.disconnect_dashboard(websocket)

    dashboard_dir = Path(__file__).parent.parent.parent / "dashboard"
    if dashboard_dir.exists():
        app.mount("/", StaticFiles(directory=str(dashboard_dir), html=True), name="dashboard")

    return app


app = create_app()
