"""
Multi-Tenant Auth, Many-to-Many Access, CLI-Only Business Provisioning & Isolation Tests
=========================================================================================
Verifies:
  1. Empty DB on initialization (zero hardcoded/demo seed credentials).
  2. Public /api/auth/register and HTTP /api/businesses creation are disabled.
  3. Password strength validation on Admin creation.
  4. Scoped Business Admin creation (can create peer admins ONLY for authorized businesses).
  5. Tenant isolation across alerts, containment, and WebSocket sensor connections.
"""

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from cyberdefense.auth import auth_store
from cyberdefense.main import workspace_manager
from cyberdefense.models import Alert, AttackType, Severity
from cyberdefense.server import app, ws_manager


@pytest.fixture
def client():
    auth_store.reset_for_tests()
    workspace_manager.reset_all()
    ws_manager.reset_connections()

    # Verify DB starts completely empty (no demo seeds)
    assert auth_store.list_admins() == []
    assert auth_store.list_businesses() == []

    # Provision ephemeral test entities exclusively via AuthStore (simulating CLI script)
    auth_store.set_admin_password("lead_adm", "LeadStrong!2026", "Lead Admin")
    auth_store.set_admin_password("biz1_adm", "Biz1Strong!2026", "Biz1 Admin")
    auth_store.set_business_secret("biz_one", "biz1-strong-secret-999", name="Biz One Store", owner_admin_username="lead_adm")
    auth_store.set_business_secret("biz_two", "biz2-strong-secret-999", name="Biz Two Store", owner_admin_username="lead_adm")
    auth_store.grant_access("biz1_adm", "biz_one")

    with TestClient(app) as test_client:
        yield test_client
    workspace_manager.reset_all()
    ws_manager.reset_connections()


def test_unauthenticated_and_disabled_routes_rejected(client):
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/clients").status_code == 401
    assert client.get("/api/clients/biz_one/status").status_code == 401

    # Public admin self-signup and HTTP business creation must be disabled
    assert client.post("/api/auth/register", json={"username": "evil", "password": "StrongPass!2026"}).status_code in (404, 405)
    assert client.post("/api/businesses", json={"business_id": "x", "name": "X", "secret": "Secret123!"}).status_code in (404, 405)


def test_many_to_many_access_and_scoped_admin_creation(client):
    # 1. biz1_adm can ONLY see biz_one, NOT biz_two
    assert client.post("/api/auth/login", json={"username": "biz1_adm", "password": "Biz1Strong!2026"}).status_code == 200
    assert {c["id"] for c in client.get("/api/clients").json()["clients"]} == {"biz_one"}
    assert client.get("/api/clients/biz_one/status").status_code == 200
    assert client.get("/api/clients/biz_two/status").status_code == 403

    # Weak password rejected
    weak = client.post(
        "/api/clients/biz_one/admins",
        json={"username": "peer_weak", "password": "123"},
    )
    assert weak.status_code == 400

    # biz1_adm cannot create an admin for biz_two (403)
    cross = client.post(
        "/api/clients/biz_two/admins",
        json={"username": "peer_two", "password": "PeerStrong!2026"},
    )
    assert cross.status_code == 403

    # biz1_adm CAN create a peer admin for biz_one
    created = client.post(
        "/api/clients/biz_one/admins",
        json={"username": "peer_one", "password": "PeerStrong!2026", "display_name": "Peer One"},
    )
    assert created.status_code == 201

    # Newly created peer_one can sign in and access biz_one (and only biz_one)
    assert client.post("/api/auth/login", json={"username": "peer_one", "password": "PeerStrong!2026"}).status_code == 200
    assert {c["id"] for c in client.get("/api/clients").json()["clients"]} == {"biz_one"}
    assert client.get("/api/clients/biz_two/status").status_code == 403

    # lead_adm can grant and revoke access between businesses it manages
    client.post("/api/auth/login", json={"username": "lead_adm", "password": "LeadStrong!2026"})
    assert {c["id"] for c in client.get("/api/clients").json()["clients"]} == {"biz_one", "biz_two"}
    assert client.post("/api/admin/access/grant", json={"username": "biz1_adm", "business_id": "biz_two"}).status_code == 200
    assert client.post("/api/admin/access/revoke", json={"username": "biz1_adm", "business_id": "biz_two"}).status_code == 200


def test_tenant_isolation_across_workspaces(client):
    client.post("/api/auth/login", json={"username": "lead_adm", "password": "LeadStrong!2026"})

    ws1 = workspace_manager.get_workspace("biz_one", "Biz One Store")
    alert = Alert(
        attack_type=AttackType.PORT_SCAN,
        mitre_id="T1046",
        severity=Severity.HIGH,
        source_ip="192.168.1.99",
        target="10.0.0.5",
        rule_summary="Port scan probe on biz_one",
    )
    ws1.alert_queue.add_alert(alert)

    act = client.post(
        f"/api/clients/biz_one/alerts/{alert.id}/action",
        json={"action_type": "BLOCK_IP", "target": "192.168.1.99", "reason": "Isolate biz_one attacker"},
    )
    assert act.status_code == 200

    assert client.get("/api/clients/biz_one/status").json()["active_firewall_rules"] == 1
    assert client.get("/api/clients/biz_two/status").json()["active_firewall_rules"] == 0
    assert client.get("/api/clients/biz_two/alerts").json() == []


def test_client_websocket_auth_and_connection_tracking(client):
    client.post("/api/auth/login", json={"username": "biz1_adm", "password": "Biz1Strong!2026"})

    before = client.get("/api/clients").json()
    assert before["connected_count"] == 0
    assert before["clients"][0]["connected"] is False

    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(
            "/ws/client",
            headers={"X-Business-Id": "biz_one", "X-Business-Secret": "invalid"},
        ):
            pass

    with client.websocket_connect(
        "/ws/client",
        headers={"X-Business-Id": "biz_one", "X-Business-Secret": "biz1-strong-secret-999"},
    ) as ws:
        initial = ws.receive_json()
        assert initial["type"] == "containment_updated"
        assert initial["business_id"] == "biz_one"
        assert "temp_held_ips" in initial["data"]
        assert "soft_held_ips" in initial["data"]

        during = client.get("/api/clients").json()
        assert during["connected_count"] == 1
        assert during["clients"][0]["connected"] is True

    after = client.get("/api/clients").json()
    assert after["connected_count"] == 0
    assert after["clients"][0]["connected"] is False
