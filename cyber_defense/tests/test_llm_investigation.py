"""Unit tests for Tier 2 LLM Investigation Layer."""

import pytest
from cyberdefense.agents import SupervisorAgent
from cyberdefense.llm import (
    CrossAlertCorrelator,
    MockProvider,
    parse_llm_json_response,
)
from cyberdefense.models import Alert, AttackType


@pytest.mark.asyncio
async def test_mock_provider_brute_force():
    provider = MockProvider()
    response = await provider.generate_investigation("brute_force compromise detected", "")
    data = parse_llm_json_response(response)
    assert "title" in data
    assert "severity" in data
    assert data["severity"] == "CRITICAL"
    assert len(data["recommended_actions"]) >= 1


def test_cross_alert_correlator():
    correlator = CrossAlertCorrelator()
    alert1 = Alert(id="ALT-1", attack_type=AttackType.PORT_SCAN, mitre_id="T1046", source_ip="192.168.1.100")
    alert2 = Alert(id="ALT-2", attack_type=AttackType.BRUTE_FORCE, mitre_id="T1110", source_ip="192.168.1.100")

    correlator.register_alert(alert1)
    correlated = correlator.register_alert(alert2)
    assert "ALT-1" in correlated


@pytest.mark.asyncio
async def test_supervisor_agent_end_to_end():
    agent = SupervisorAgent(provider=MockProvider())
    alert = Alert(
        attack_type=AttackType.BRUTE_FORCE,
        mitre_id="T1110",
        source_ip="192.168.1.105",
        target="admin",
        rule_summary="Password spray crossed threshold",
    )
    report = await agent.coordinate_investigation(alert)
    assert report.alert_id == alert.id
    assert report.title != ""
    assert len(report.recommended_actions) >= 1
    assert alert.investigation_report is not None


@pytest.mark.asyncio
async def test_false_positive_auto_triage_backup():
    agent = SupervisorAgent(provider=MockProvider())
    alert = Alert(
        attack_type=AttackType.DATA_EXFILTRATION,
        mitre_id="T1041",
        source_ip="10.0.0.5",
        target="10.0.0.200",
        rule_summary="Data transfer crossed 100MB threshold to 10.0.0.200 (user: backup-svc)",
    )
    report = await agent.coordinate_investigation(alert)
    assert report.verdict == "FALSE_POSITIVE"
    assert report.is_false_positive is True
    assert alert.status.value == "DISMISSED"
    assert alert.admin_action == "AUTO_DISMISSED"
    assert report.severity.value == "LOW"


@pytest.mark.asyncio
async def test_false_positive_auto_triage_employee_typo():
    agent = SupervisorAgent(provider=MockProvider())
    alert = Alert(
        attack_type=AttackType.BRUTE_FORCE,
        mitre_id="T1110",
        source_ip="10.0.0.45",
        target="sarah",
        rule_summary="Multiple authentication failures for sarah on internal workstation 10.0.0.45",
    )
    report = await agent.coordinate_investigation(alert)
    assert report.verdict == "FALSE_POSITIVE"
    assert report.is_false_positive is True
    assert alert.status.value == "DISMISSED"


@pytest.mark.asyncio
async def test_tenant_workspace_mixed_traffic_triage():
    """Verify TenantWorkspace detects and separates live false positives from real attacks."""
    from datetime import datetime, timedelta
    from cyberdefense.main import TenantWorkspace
    from cyberdefense.models import EventType, LogEvent

    ws = TenantWorkspace("test_mixed_triage")
    now = datetime.utcnow()

    # 1. Benign internal workstation typo (sarah)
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
                details="SSH auth failure from employee workstation",
            )
        )

    # 2. Confirmed external brute force from untrusted IP
    for i in range(6):
        await ws.dispatch_event(
            LogEvent(
                timestamp=now + timedelta(seconds=20 + i),
                source_ip="218.188.2.4",
                dest_ip="10.0.0.5",
                dest_port=22,
                event_type=EventType.AUTH_LOGIN,
                user="admin",
                status="FAILURE",
                details="External dictionary brute force attempt",
            )
        )

    await ws.wait_for_background_tasks()
    alerts = ws.alert_queue.get_all_alerts()
    try:
        assert len(alerts) >= 2
        assert any(a.investigation_report and a.investigation_report["verdict"] == "FALSE_POSITIVE" for a in alerts)
        assert any(a.investigation_report and a.investigation_report["verdict"] == "CONFIRMED_THREAT" for a in alerts)
    finally:
        ws.reset_state()


@pytest.mark.asyncio
async def test_port_scan_backup_sql_probe_is_never_marked_false_positive():
    """Regression: HTTP 404 probing GET /backup.sql must be CONFIRMED_THREAT, not backup FP."""
    from datetime import datetime
    from cyberdefense.models import EventType, LogEvent

    agent = SupervisorAgent(provider=MockProvider())
    alert = Alert(
        attack_type=AttackType.PORT_SCAN,
        mitre_id="T1046",
        source_ip="127.0.0.1",
        target="localhost (ports: 5000)",
        rule_summary="Sensitive recon sweep: 2 sensitive paths probed within 60s from 127.0.0.1",
        evidence_events=[
            LogEvent(
                timestamp=datetime.utcnow(),
                source_ip="127.0.0.1",
                dest_port=5000,
                event_type=EventType.CONNECTION,
                status="REJECTED",
                details="HTTP 404 web path probe: GET /.env",
            ),
            LogEvent(
                timestamp=datetime.utcnow(),
                source_ip="127.0.0.1",
                dest_port=5000,
                event_type=EventType.CONNECTION,
                status="REJECTED",
                details="HTTP 404 web path probe: GET /backup.sql",
            ),
        ],
    )
    report = await agent.coordinate_investigation(alert)
    assert report.is_false_positive is False
    assert report.verdict == "CONFIRMED_THREAT"
    assert "Backup" not in report.title

