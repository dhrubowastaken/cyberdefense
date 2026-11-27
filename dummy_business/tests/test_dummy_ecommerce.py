"""
Standalone Integration Tests for ApexMart Demo Business
=======================================================
Verifies storefront pages, hashed customer registration & login (zero seeded weak users),
realistic vulnerabilities (unsigned cookie forgery, mass-assignment role tampering,
bulk data export), and real-time TEMP_HOLD / SOFT_HOLD / BLOCK_IP enforcement.
"""

import asyncio
from datetime import datetime, timedelta, timezone
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fastapi.testclient import TestClient

from app.config import DB_PATH
from app.database import init_db
from app.main import app
from app.sensor import CyberDefenseSensor


@pytest.fixture(scope="module", autouse=True)
def setup_database():
    if DB_PATH.exists():
        DB_PATH.unlink()
    init_db()
    yield
    if DB_PATH.exists():
        DB_PATH.unlink()


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_storefront_and_robots(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert "ApexMart" in resp.text

    robots = client.get("/robots.txt")
    assert robots.status_code == 200
    assert "/admin" in robots.text


def test_auth_login_and_register(client):
    res_fail = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "WrongPassword99!"},
        headers={"Accept": "application/json"},
    )
    assert res_fail.status_code == 401

    res_reg = client.post(
        "/api/auth/register",
        json={"username": "fresh_tester", "password": "TestUser123!Strong"},
        headers={"Accept": "application/json"},
    )
    assert res_reg.status_code == 201
    assert res_reg.json()["user"]["role"] == "customer"

    res_cust = client.post(
        "/api/auth/login",
        json={"username": "fresh_tester", "password": "TestUser123!Strong"},
        headers={"Accept": "application/json"},
    )
    assert res_cust.status_code == 200
    assert res_cust.json()["user"]["role"] == "customer"


def test_admin_access_denied_for_customer_then_exploitable(client):
    client.post(
        "/api/auth/register",
        json={"username": "exploit_cust", "password": "CustPass!Strong99"},
        headers={"Accept": "application/json"},
    )
    login = client.post(
        "/api/auth/login",
        json={"username": "exploit_cust", "password": "CustPass!Strong99"},
        headers={"Accept": "application/json"},
    )
    assert login.status_code == 200
    uid = login.json()["user"]["id"]

    client.cookies.set("apexmart_session", f"{uid}:exploit_cust:customer")
    assert client.get("/admin").status_code == 403
    assert client.get("/api/admin/customers/export").status_code == 403

    orders_resp = client.get("/orders")
    assert orders_resp.status_code == 200
    assert "Account Settings" in orders_resp.text
    assert "exploit_cust" in orders_resp.text

    tamper = client.post(
        "/api/user/profile",
        json={"role": "admin"},
        headers={"Accept": "application/json"},
    )
    assert tamper.status_code == 200
    assert tamper.json()["user"]["role"] == "admin"

    client.cookies.set("apexmart_session", f"{uid}:exploit_cust:admin")
    assert client.get("/admin").status_code == 200

    export = client.get("/api/admin/customers/export")
    assert export.status_code == 200
    assert export.json()["records_count"] > 0
    assert export.json()["simulated_egress_bytes"] > 100_000_000
    client.cookies.clear()


def test_realtime_push_containment_and_hold_enforcement(client):
    assert CyberDefenseSensor.instance is not None
    sensor = CyberDefenseSensor.instance
    assert sensor.connected is False

    sensor._explicit_config = True
    sensor.business_id = "testbiz"
    sensor.business_secret = "testbiz-secret-value"
    assert sensor._auth_headers() == {
        "X-Business-Id": "testbiz",
        "X-Business-Secret": "testbiz-secret-value",
    }

    test_ip = "198.51.100.77"
    headers = {"X-Forwarded-For": test_ip, "Accept": "application/json"}
    assert client.get("/health", headers=headers).status_code == 200

    # 1. Soft Hold (60s awaiting admin response) returns HTTP 429 + countdown
    expires = (datetime.now(timezone.utc) + timedelta(seconds=45)).isoformat()
    sensor.apply_containment_state({
        "soft_holds": {test_ip: {"alert_id": "ALT-1", "expires_at": expires, "reason": "Pending admin"}}
    })
    res_hold = client.get("/health", headers=headers)
    assert res_hold.status_code == 429
    assert res_hold.json()["error"] == "SECURITY_HOLD"
    assert res_hold.json()["auto_block_in_seconds"] >= 1

    # 2. Hard IP Block returns HTTP 403 ACCESS_DENIED
    sensor.apply_containment_state({"blocked_ips": [test_ip]})
    res_block = client.get("/health", headers=headers)
    assert res_block.status_code == 403
    assert res_block.json()["error"] == "ACCESS_DENIED"

    # 3. Account Suspension
    sensor.apply_containment_state({"suspended_accounts": ["fresh_tester"]})
    client.cookies.set("apexmart_session", "1:fresh_tester:customer")
    res_susp = client.get("/health", headers={"Accept": "application/json"})
    client.cookies.clear()
    assert res_susp.status_code == 403
    assert res_susp.json()["error"] == "ACCOUNT_SUSPENDED"

    # 4. System Shutdown (Tier 3)
    sensor.apply_containment_state({"system_shutdown": True, "shutdown_reason": "Emergency Tier 3 test"})
    res_down = client.get("/health", headers={"Accept": "application/json"})
    assert res_down.status_code == 503
    assert res_down.json()["error"] == "SYSTEM_LOCKDOWN"

    sensor.apply_containment_state({})
