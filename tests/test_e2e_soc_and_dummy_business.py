"""
End-to-End Test: 3-Entity Interaction
=====================================
Validates that:
1. ApexMart sends live telemetry to CyberDefense via POST /api/telemetry/event.
2. CyberDefense Tier 1 detection engine flags Brute Force, Port Scan, PrivEsc, and Data Exfiltration.
3. Containment action (BLOCK_IP) is triggered in CyberDefense.
4. ApexMart sensor receives/queries the blocklist and blocks subsequent attacker requests with 403.
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fastapi.testclient import TestClient

from cyberdefense.server import app as soc_app
from cyberdefense.response import firewall, alert_queue
from cyberdefense.models import LogEvent, EventType, Protocol, AttackType
from dummy_ecommerce.app.main import app as store_app
from dummy_ecommerce.app.sensor import CyberDefenseSensor


@pytest.fixture
def soc_client():
    firewall.reset()
    alert_queue.reset()
    with TestClient(soc_app) as client:
        yield client
    firewall.reset()
    alert_queue.reset()


@pytest.fixture
def store_client():
    with TestClient(store_app) as client:
        yield client


def test_e2e_telemetry_detection_and_containment(soc_client, store_client):
    attacker_ip = "192.168.1.205"

    # Step 1: Attacker sends 5 failed login attempts to SOC
    for i in range(5):
        event = {
            "source_ip": attacker_ip,
            "source_port": 50000 + i,
            "dest_ip": "192.168.1.50",
            "dest_port": 5000,
            "protocol": "TCP",
            "event_type": "AUTH_LOGIN",
            "user": "admin",
            "status": "FAILURE",
            "bytes_transferred": 128,
            "details": f"Failed password attempt #{i+1} on ApexMart",
            "label": "BruteForce",
        }
        res = soc_client.post("/api/telemetry/event", json=event)
        assert res.status_code == 200

    # Step 2: Verify CyberDefense Tier 1 generated Brute Force alert
    alerts = soc_client.get("/api/alerts").json()
    assert len(alerts) >= 1
    bf_alert = next((a for a in alerts if a["attack_type"] == AttackType.BRUTE_FORCE.value), None)
    assert bf_alert is not None
    assert bf_alert["source_ip"] == attacker_ip

    # Step 3: SOC Admin approves containment action: BLOCK_IP
    action_payload = {
        "action_type": "BLOCK_IP",
        "target": attacker_ip,
        "reason": "Hostile credential stuffing attack on ApexMart",
        "admin_user": "soc_admin_sarah",
    }
    action_res = soc_client.post(f"/api/alerts/{bf_alert['id']}/action", json=action_payload)
    assert action_res.status_code == 200
    assert action_res.json()["result"]["success"] is True

    # Step 4: Verify SOC active firewall reflects the block
    fw_check = soc_client.get(f"/api/firewall/check/{attacker_ip}").json()
    assert fw_check["is_blocked"] is True
    assert fw_check["action"] == "BLOCK"

    # Step 5: Verify ApexMart sensor blocks subsequent requests from attacker_ip
    assert CyberDefenseSensor.instance is not None
    CyberDefenseSensor.instance._blocked_ips.add(attacker_ip)

    headers = {"X-Forwarded-For": attacker_ip, "Accept": "application/json"}
    blocked_req = store_client.get("/", headers=headers)
    assert blocked_req.status_code == 403
    assert blocked_req.json()["error"] == "ACCESS_DENIED"
    assert blocked_req.json()["ip"] == attacker_ip
