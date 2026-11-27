"""Unit tests for Response Engine, Temp Hold, and 60s Auto-Block Escalation."""

import asyncio
from datetime import datetime, timedelta
import pytest

from cyberdefense.config import settings
from cyberdefense.main import TenantWorkspace
from cyberdefense.models import ActionType, Alert, AlertStatus, AttackType, EventType, LogEvent
from cyberdefense.response import AlertQueue, FirewallSimulator


def test_firewall_simulator_block_and_holds():
    fw = FirewallSimulator()
    rule_id = fw.block_ip("192.168.1.99", "Suspicious scanning")
    assert fw.is_ip_blocked("192.168.1.99")
    assert rule_id.startswith("FW-BLK-")

    unblocked = fw.unblock_ip("192.168.1.99")
    assert unblocked is True
    assert not fw.is_ip_blocked("192.168.1.99")


@pytest.mark.asyncio
async def test_action_executor_and_queue():
    queue = AlertQueue()
    alert = Alert(attack_type=AttackType.BRUTE_FORCE, mitre_id="T1110", source_ip="192.168.1.200")
    queue.add_alert(alert)

    result_data = await queue.take_action(
        alert_id=alert.id,
        action_type=ActionType.BLOCK_IP,
        target="192.168.1.200",
        reason="Admin approved mitigation",
    )
    assert result_data["result"]["success"] is True
    assert alert.admin_action == "BLOCK_IP"
    assert alert.status.value == "ACTIONED"


@pytest.mark.asyncio
async def test_temp_hold_auto_releases_on_false_positive():
    ws = TenantWorkspace("test_fp_hold")
    now = datetime.utcnow()
    try:
        for i in range(5):
            await ws.dispatch_event(
                LogEvent(
                    timestamp=now + timedelta(seconds=i),
                    source_ip="10.0.0.45",
                    dest_ip="10.0.0.5",
                    dest_port=22,
                    event_type=EventType.AUTH_LOGIN,
                    user="sarah",
                    status="FAILURE",
                    details="SSH failure from employee workstation",
                )
            )
        await ws.wait_for_background_tasks()
        assert ws.firewall.is_ip_temp_held("10.0.0.45") is False
        assert ws.firewall.is_ip_soft_held("10.0.0.45") is False
        assert ws.firewall.is_ip_blocked("10.0.0.45") is False
    finally:
        ws.reset_state()


@pytest.mark.asyncio
async def test_soft_hold_auto_escalates_to_block_ip_on_timeout(monkeypatch):
    monkeypatch.setattr(settings.approval, "auto_block_timeout_seconds", 1)
    ws = TenantWorkspace("test_autoblock_hold")
    now = datetime.utcnow()
    try:
        for i, path in enumerate(["/.env", "/backup.sql"]):
            await ws.dispatch_event(
                LogEvent(
                    timestamp=now + timedelta(seconds=i),
                    source_ip="203.0.113.55",
                    dest_ip="10.0.0.5",
                    dest_port=5000,
                    event_type=EventType.CONNECTION,
                    status="REJECTED",
                    details=f"HTTP 404 web path probe: GET {path}",
                )
            )
        await ws.wait_for_background_tasks()

        # Confirmed threat stays in SOFT_HOLD until admin responds or timeout fires
        assert ws.firewall.is_ip_temp_held("203.0.113.55") is False
        assert ws.firewall.is_ip_soft_held("203.0.113.55") is True
        assert ws.firewall.is_ip_blocked("203.0.113.55") is False

        # After 1s + margin, AutoEscalation enforces BLOCK_IP automatically
        await asyncio.sleep(1.35)
        assert ws.firewall.is_ip_soft_held("203.0.113.55") is False
        assert ws.firewall.is_ip_blocked("203.0.113.55") is True
        alerts = ws.alert_queue.get_all_alerts()
        assert alerts[0].status == AlertStatus.ACTIONED
        assert alerts[0].admin_action == "AUTO_BLOCKED_TIMEOUT"
    finally:
        ws.reset_state()
