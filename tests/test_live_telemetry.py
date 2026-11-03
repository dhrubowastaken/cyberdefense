"""
Test live external telemetry ingestion and firewall check endpoints.
"""

import pytest
from fastapi.testclient import TestClient

from cyberdefense.server import app
from cyberdefense.response import firewall
from cyberdefense.models import EventType, Protocol


@pytest.fixture
def client():
    firewall.reset()
    with TestClient(app) as test_client:
        yield test_client
    firewall.reset()


def test_live_telemetry_event_ingestion(client):
    payload = {
        "source_ip": "192.168.1.150",
        "source_port": 49152,
        "dest_ip": "192.168.1.50",
        "dest_port": 5000,
        "protocol": "TCP",
        "event_type": "AUTH_LOGIN",
        "user": "victim_user",
        "status": "FAILURE",
        "bytes_transferred": 128,
        "details": "Failed password attempt on ApexMart",
    }
    response = client.post("/api/telemetry/event", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "INGESTED"
    assert "event_id" in data


def test_firewall_check_endpoint(client):
    ip = "192.168.1.99"
    # Not blocked initially
    res1 = client.get(f"/api/firewall/check/{ip}")
    assert res1.status_code == 200
    assert res1.json()["is_blocked"] is False
    assert res1.json()["action"] == "ALLOW"

    # Block IP
    rule_id = firewall.block_ip(ip, reason="Test block rule")

    # Now blocked
    res2 = client.get(f"/api/firewall/check/{ip}")
    assert res2.status_code == 200
    assert res2.json()["is_blocked"] is True
    assert res2.json()["action"] == "BLOCK"
    assert res2.json()["rule"]["rule_id"] == rule_id

    # Check blocked-ips list
    res3 = client.get("/api/firewall/blocked-ips")
    assert res3.status_code == 200
    assert ip in res3.json()

