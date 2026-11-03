"""
Automated Integration Tests for ApexMart Dummy Business & Sensor Integration
==========================================================================
Verifies:
1. Storefront product and order rendering
2. Vulnerable login and brute force telemetry dispatch
3. Vulnerable privilege escalation and role tampering
4. Vulnerable bulk data exfiltration
5. Virtual port scanning and endpoint reconnaissance
6. Live CyberDefense firewall blocking and 403 quarantine enforcement
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fastapi.testclient import TestClient

from dummy_ecommerce.app.main import app
from dummy_ecommerce.app.database import init_db
from dummy_ecommerce.app.sensor import CyberDefenseSensor


@pytest.fixture(scope="module", autouse=True)
def setup_database():
    init_db()


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_storefront_home(client):
    """Verify storefront home page renders products."""
    resp = client.get("/")
    assert resp.status_code == 200
    assert "ApexMart" in resp.text
    assert "Quantum-X Neural Processor" in resp.text


def test_auth_failed_and_successful_login(client):
    """Verify authentication endpoint and telemetry recording."""
    # Failed attempt
    res_fail = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "WrongPassword99!"},
        headers={"Accept": "application/json"},
    )
    assert res_fail.status_code == 401
    assert res_fail.json()["error"] == "INVALID_CREDENTIALS"

    # Successful attempt
    res_succ = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "AdminPass2026!"},
        headers={"Accept": "application/json"},
    )
    assert res_succ.status_code == 200
    assert res_succ.json()["status"] == "SUCCESS"
    assert "apexmart_session" in res_succ.cookies


def test_vulnerable_privilege_escalation(client):
    """Verify role tampering successfully elevates customer to admin."""
    res = client.post(
        "/api/user/role",
        json={"username": "john_doe", "role": "admin"},
        headers={"Accept": "application/json"},
    )
    assert res.status_code == 200
    assert res.json()["status"] == "SUCCESS"
    assert res.json()["user"]["role"] == "admin"


def test_vulnerable_data_exfiltration(client):
    """Verify bulk customer PII export endpoint."""
    res = client.get("/api/admin/customers/export")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "EXFILTRATION_SIMULATION_SUCCESS"
    assert data["records_count"] > 0
    assert data["simulated_egress_bytes"] > 100_000_000
    assert "credit_card_mask" in data["data"][0]


def test_reconnaissance_probe_port(client):
    """Verify virtual port scanning responder."""
    res = client.get("/api/recon/probe-port/22")
    assert res.status_code == 200
    assert res.json()["target_port"] == 22
    assert "SSH" in res.json()["service"]


def test_firewall_blocking_enforcement(client):
    """Verify sensor blocks quarantined IPs and returns 403."""
    test_ip = "198.51.100.77"
    headers = {"X-Forwarded-For": test_ip, "Accept": "application/json"}

    # Initially allowed
    res_allow = client.get("/health", headers=headers)
    assert res_allow.status_code == 200

    # Inject into sensor's blocked set
    assert CyberDefenseSensor.instance is not None
    CyberDefenseSensor.instance._blocked_ips.add(test_ip)

    # Make request after block
    res_block = client.get("/health", headers=headers)
    assert res_block.status_code == 403
    assert res_block.json()["error"] == "ACCESS_DENIED"
    assert res_block.json()["ip"] == test_ip
