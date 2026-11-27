"""
Test Consolidated Multi-Tenant Architecture
===========================================
Validates that the end-to-end pipeline executes cleanly with isolated
TenantWorkspace instances across detection, multi-agent coordination, and containment.
"""

from datetime import datetime, timedelta
from unittest.mock import AsyncMock
import pytest

from cyberdefense.agents import SupervisorAgent
from cyberdefense.detection import (
    BruteForceDetector,
    DataExfiltrationDetector,
    TriggerAgent,
)
from cyberdefense.llm import MockProvider
from cyberdefense.main import TenantWorkspace
from cyberdefense.models import (
    ActionType,
    Alert,
    AlertStatus,
    AttackType,
    EventType,
    LogEvent,
    Protocol,
    Severity,
)
from cyberdefense.response import AlertQueue, FirewallSimulator


def _make_port_scan_events(src_ip: str = "192.168.1.105") -> list[LogEvent]:
    now = datetime.utcnow()
    return [
        LogEvent(
            timestamp=now + timedelta(seconds=i),
            source_ip=src_ip,
            source_port=45000 + i,
            dest_ip="10.0.0.5",
            dest_port=port,
            protocol=Protocol.TCP,
            event_type=EventType.CONNECTION,
            status="CLOSED",
            details=f"SYN probe on port {port}",
        )
        for i, port in enumerate([21, 22, 23, 25, 80, 110, 139, 443, 445, 3306, 8080])
    ]


def _make_brute_force_events(src_ip: str = "192.168.1.105") -> list[LogEvent]:
    now = datetime.utcnow()
    events = [
        LogEvent(
            timestamp=now + timedelta(seconds=i),
            source_ip=src_ip,
            dest_ip="10.0.0.5",
            dest_port=22,
            event_type=EventType.AUTH_LOGIN,
            user="admin",
            status="FAILURE",
            details=f"Failed password attempt #{i + 1}",
        )
        for i in range(5)
    ]
    events.append(
        LogEvent(
            timestamp=now + timedelta(seconds=10),
            source_ip=src_ip,
            dest_ip="10.0.0.5",
            dest_port=22,
            event_type=EventType.AUTH_LOGIN,
            user="admin",
            status="SUCCESS",
            details="Accepted password after failures",
        )
    )
    return events


@pytest.mark.asyncio
async def test_consolidated_detection_pipeline():
    """Verify TriggerAgent and detectors run cleanly from detection.py."""
    trigger = TriggerAgent()
    events = _make_port_scan_events()

    alerts = []
    for evt in events:
        res = await trigger.handle_log_event(evt)
        alerts.extend(res)

    assert len(alerts) >= 1
    assert alerts[0].attack_type == AttackType.PORT_SCAN
    assert alerts[0].source_ip == "192.168.1.105"


@pytest.mark.asyncio
async def test_consolidated_investigation_and_auto_triage():
    """Verify SupervisorAgent accurately triages both false positives and confirmed threats."""
    agent = SupervisorAgent(provider=MockProvider())

    # 1. False Positive (Backup)
    fp_event = LogEvent(
        timestamp=datetime.utcnow(),
        source_ip="10.0.0.5",
        dest_ip="10.0.0.200",
        dest_port=445,
        event_type=EventType.DATA_TRANSFER,
        user="backup-svc",
        bytes_transferred=120 * 1024 * 1024,
        details="Scheduled database backup synchronization to internal storage NAS (10.0.0.200)",
    )
    detector = DataExfiltrationDetector()
    alert = detector.process_event(fp_event)
    assert alert is not None

    report = await agent.coordinate_investigation(alert)
    assert report.is_false_positive is True
    assert report.verdict == "FALSE_POSITIVE"
    assert report.severity == Severity.LOW
    assert "Database Backup" in report.title

    # 2. Confirmed Attack (External Brute Force Breach)
    bf_events = _make_brute_force_events()
    bf_detector = BruteForceDetector()
    attack_alert = None
    for e in bf_events:
        a = bf_detector.process_event(e)
        if a and a.severity == Severity.CRITICAL:
            attack_alert = a

    assert attack_alert is not None
    threat_report = await agent.coordinate_investigation(attack_alert)
    assert threat_report.is_false_positive is False
    assert threat_report.verdict == "CONFIRMED_THREAT"
    assert threat_report.severity == Severity.CRITICAL
    assert attack_alert.status == AlertStatus.REVIEWED
    assert any(act.action == ActionType.BLOCK_IP for act in threat_report.recommended_actions)


@pytest.mark.asyncio
async def test_consolidated_response_containment():
    """Verify FirewallSimulator and AlertQueue in response.py."""
    fw = FirewallSimulator()
    AlertQueue(firewall_sim=fw)

    rule_id = fw.block_ip("192.168.1.105", reason="Credential breach")
    assert fw.is_ip_blocked("192.168.1.105") is True
    assert rule_id.startswith("FW-BLK-")

    fw.unblock_ip("192.168.1.105")
    assert fw.is_ip_blocked("192.168.1.105") is False


@pytest.mark.asyncio
async def test_workspace_midstream_ip_block():
    """Verify blocking an IP inside a TenantWorkspace drops subsequent events for that client."""
    ws = TenantWorkspace("test_tenant_block")
    test_ip = "192.168.1.222"

    event1 = LogEvent(
        source_ip=test_ip,
        dest_ip="10.0.0.5",
        dest_port=22,
        event_type=EventType.AUTH_LOGIN,
        status="FAILURE",
    )
    await ws.dispatch_event(event1)
    assert event1.status == "FAILURE"

    ws.firewall.block_ip(test_ip, reason="Analyst blocked IP")
    assert ws.firewall.is_ip_blocked(test_ip) is True

    event2 = LogEvent(
        source_ip=test_ip,
        dest_ip="10.0.0.5",
        dest_port=22,
        event_type=EventType.AUTH_LOGIN,
        status="FAILURE",
    )
    await ws.dispatch_event(event2)
    assert event2.status == "BLOCKED"
    assert "FIREWALL PERIMETER DROP" in event2.details


@pytest.mark.asyncio
async def test_async_investigation_forwarding_and_midstream_blocking():
    """Verify supervisor investigation finishes and forwards reports on workspace EventBus."""
    ws = TenantWorkspace("test_tenant_async")
    investigated_alerts = []

    async def on_inv(alert_data):
        investigated_alerts.append(alert_data)

    ws.bus.subscribe("alert_investigated", on_inv)

    attacker_ip = "192.168.1.188"
    other_ip = "192.168.1.199"

    alert = Alert(
        attack_type=AttackType.PORT_SCAN,
        mitre_id="T1046",
        source_ip=attacker_ip,
        target="10.0.0.5",
        rule_summary=f"Port scan from {attacker_ip}",
    )
    await ws.bus.publish("alert_generated", alert)

    await ws.alert_queue.take_action(
        alert_id=alert.id,
        action_type="BLOCK_IP",
        target=attacker_ip,
        reason="Manual block mid-stream",
    )
    assert ws.firewall.is_ip_blocked(attacker_ip) is True

    blocked_evt = LogEvent(source_ip=attacker_ip, dest_ip="10.0.0.5", dest_port=80, event_type=EventType.CONNECTION)
    allowed_evt = LogEvent(source_ip=other_ip, dest_ip="10.0.0.5", dest_port=80, event_type=EventType.CONNECTION)

    await ws.dispatch_event(blocked_evt)
    assert blocked_evt.status == "BLOCKED"

    await ws.dispatch_event(allowed_evt)
    assert allowed_evt.status != "BLOCKED"

    await ws.wait_for_background_tasks()
    assert len(investigated_alerts) >= 1
    assert alert.investigation_report is not None
    assert "title" in alert.investigation_report


@pytest.mark.asyncio
async def test_pre_mitigated_alert_skips_llm_if_ip_already_blocked():
    """Verify already-blocked IPs bypass LLM and get marked as PRE_MITIGATED."""
    fw = FirewallSimulator()
    blocked_ip = "192.168.99.77"
    rule_id = fw.block_ip(blocked_ip, reason="Prior attack containment")

    agent = SupervisorAgent(firewall_sim=fw)
    agent.provider.generate_investigation = AsyncMock()

    alert = Alert(
        attack_type=AttackType.PORT_SCAN,
        mitre_id="T1046",
        severity=Severity.HIGH,
        source_ip=blocked_ip,
        target="10.0.0.5",
        rule_summary=f"Port scan reconnaissance from {blocked_ip}",
    )

    report = await agent.coordinate_investigation(alert)
    agent.provider.generate_investigation.assert_not_called()

    assert report.verdict == "PRE_MITIGATED"
    assert report.model_used == "firewall-containment-cache"
    assert rule_id in report.executive_summary
    assert alert.status == AlertStatus.ACTIONED
    assert alert.admin_action == "ALREADY_BLOCKED"
    assert alert.severity == Severity.LOW
