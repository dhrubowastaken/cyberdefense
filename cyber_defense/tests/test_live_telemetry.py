"""
Test authenticated live external telemetry ingestion.
"""

import pytest
from fastapi.testclient import TestClient

from cyberdefense.auth import auth_store
from cyberdefense.main import workspace_manager
from cyberdefense.server import app, ws_manager


@pytest.fixture
def client():
    auth_store.reset_for_tests()
    workspace_manager.reset_all()
    ws_manager.reset_connections()
    auth_store.create_business("teststore", "TestStore App", "StoreSec!Strong99")
    with TestClient(app) as test_client:
        yield test_client
    workspace_manager.reset_all()
    ws_manager.reset_connections()


def test_live_telemetry_requires_valid_business_credentials(client):
    payload = {
        "source_ip": "192.168.1.150",
        "source_port": 49152,
        "dest_ip": "10.0.0.5",
        "dest_port": 443,
        "protocol": "TCP",
        "event_type": "AUTH_LOGIN",
        "user": "victim_user",
        "status": "FAILURE",
        "bytes_transferred": 128,
        "details": "Failed password attempt on external web portal",
    }

    # Unauthenticated request must fail
    no_auth = client.post("/api/telemetry/event", json=payload)
    assert no_auth.status_code == 401

    bad_auth = client.post(
        "/api/telemetry/event",
        json=payload,
        headers={"X-Business-Id": "teststore", "X-Business-Secret": "wrong-secret"},
    )
    assert bad_auth.status_code == 401

    # Valid provisioned business credentials succeed and route into teststore workspace
    ok_res = client.post(
        "/api/telemetry/event",
        json=payload,
        headers={"X-Business-Id": "teststore", "X-Business-Secret": "StoreSec!Strong99"},
    )
    assert ok_res.status_code == 200
    data = ok_res.json()
    assert data["status"] == "INGESTED"
    assert data["business_id"] == "teststore"
    assert "event_id" in data
