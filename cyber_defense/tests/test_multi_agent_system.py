"""
Multi-Agent AI Architecture & Tiered Approval Tests
===================================================
Verifies every Design Project-I capability in CyberDefense:
  1. ThreatIntelAgent (malicious IOC match vs. trusted asset whitelist)
  2. BehaviorAgent / UEBA (normal vs. anomalous user baselines + endpoint risk scores)
  3. SupervisorAgent coordination, agent_message bus events & Priority Ranking
  4. Tiered Approval Policy (Tier 3 confirmation gate for ISOLATE_HOST / SYSTEM_SHUTDOWN)
  5. Analyst Override & Account Suspension / System Restore endpoints
"""

from datetime import datetime
import pytest
from fastapi.testclient import TestClient

from cyberdefense.agents import (
    BehaviorAgent,
    SupervisorAgent,
    ThreatIntelAgent,
    get_approval_tier,
)
from cyberdefense.auth import auth_store
from cyberdefense.llm import MockProvider
from cyberdefense.main import workspace_manager
from cyberdefense.models import (
    ActionType,
    Alert,
    ApprovalTier,
    AttackType,
    EntityStatus,
    EventType,
    LogEvent,
    Severity,
)
from cyberdefense.server import app, ws_manager


def test_threat_intel_ioc_and_trusted_assets():
    intel = ThreatIntelAgent()

    bad = intel.lookup(source_ip="218.188.2.4", target="10.0.0.5", user="root")
    assert bad.reputation == "MALICIOUS"
    assert bad.reputation_score >= 0.90

    good = intel.lookup(source_ip="10.0.0.10", target="10.0.0.5", user="nessus-scanner")
    assert good.reputation == "TRUSTED_INTERNAL"
    assert good.reputation_score <= 0.10


def test_ueba_behavior_agent_normal_vs_anomalous():
    behavior = BehaviorAgent()

    # Normal employee typo on assigned workstation
    typo_event = LogEvent(
        source_ip="10.0.0.45",
        dest_ip="10.0.0.5",
        dest_port=22,
        event_type=EventType.AUTH_LOGIN,
        user="sarah",
        status="SUCCESS",
        timestamp=datetime(2026, 11, 27, 11, 30, 0),
    )
    typo_alert = Alert(
        attack_type=AttackType.BRUTE_FORCE,
        mitre_id="T1110",
        source_ip="10.0.0.45",
        target="sarah",
        evidence_events=[typo_event],
    )
    normal_result = behavior.assess_alert(typo_alert, is_trusted_asset=True)
    assert normal_result.is_normal is True
    assert normal_result.anomaly_score < 0.40

    # External untrusted attacker forcing admin credentials
    attack_event = LogEvent(
        source_ip="218.188.2.4",
        dest_ip="10.0.0.5",
        dest_port=22,
        event_type=EventType.AUTH_LOGIN,
        user="admin",
        status="SUCCESS",
        timestamp=datetime(2026, 11, 27, 2, 15, 0),
    )
    attack_alert = Alert(
        attack_type=AttackType.BRUTE_FORCE,
        mitre_id="T1110",
        severity=Severity.CRITICAL,
        source_ip="218.188.2.4",
        target="admin",
        evidence_events=[attack_event],
    )
    bad_result = behavior.assess_alert(attack_alert, is_trusted_asset=False)
    assert bad_result.is_normal is False
    assert bad_result.anomaly_score >= 0.70

    behavior.record_incident_risk(attack_alert, is_false_positive=False)
    high_risk = behavior.get_high_risk_entities()
    assert any(e.entity_id == "218.188.2.4" and e.status == EntityStatus.COMPROMISED for e in high_risk)


@pytest.mark.asyncio
async def test_supervisor_coordination_and_urgency_sorting():
    ws = workspace_manager.get_workspace("unit_test_sorting")
    ws.reset_state()

    messages_seen = []

    async def capture_msg(msg):
        messages_seen.append(msg)

    ws.bus.subscribe("agent_message", capture_msg)
    try:
        supervisor = SupervisorAgent(
            provider=MockProvider(),
            event_bus=ws.bus,
            firewall_sim=ws.firewall,
        )

        # Lower-priority port scan
        scan_alert = Alert(
            attack_type=AttackType.PORT_SCAN,
            mitre_id="T1046",
            severity=Severity.MEDIUM,
            source_ip="192.168.1.55",
            target="10.0.0.5",
            rule_summary="Port scan probe across 12 ports",
        )
        # Higher-priority critical exfiltration to known malicious C2
        exfil_alert = Alert(
            attack_type=AttackType.DATA_EXFILTRATION,
            mitre_id="T1041",
            severity=Severity.CRITICAL,
            source_ip="198.51.100.77",
            target="198.51.100.77",
            rule_summary="Mass data exfiltration (150MB) to external drop server",
            rule_metadata={"megabytes": 150.0},
        )

        # Register scan first, then exfiltration
        await supervisor.coordinate_investigation(scan_alert)
        ws.alert_queue.add_alert(scan_alert)

        await supervisor.coordinate_investigation(exfil_alert)
        ws.alert_queue.add_alert(exfil_alert)

        ranked = ws.alert_queue.get_all_alerts()
        assert ranked[0].id == exfil_alert.id
        assert ranked[0].priority_rank == 1
        assert ranked[0].priority_score > ranked[1].priority_score
        assert any(m["sender"] == "BehaviorAgent" for m in messages_seen)
        assert any(m["sender"] == "ThreatIntelAgent" for m in messages_seen)
        assert any(m["sender"] == "ResponderAgent" for m in messages_seen)
    finally:
        ws.bus.unsubscribe("agent_message", capture_msg)
        workspace_manager.reset_all()


def test_tiered_approval_gate_and_override_api():
    auth_store.reset_for_tests()
    workspace_manager.reset_all()
    ws_manager.reset_connections()
    auth_store.set_admin_password("tier3_admin", "Tier3Strong!2026", "Tier 3 Tester")
    auth_store.set_business_secret("tierbiz", "tierbiz-secret-strong-99", name="Tier Test App", owner_admin_username="tier3_admin")

    assert get_approval_tier(ActionType.DISMISS) == ApprovalTier.TIER_1_AUTO
    assert get_approval_tier(ActionType.BLOCK_IP) == ApprovalTier.TIER_2_ANALYST
    assert get_approval_tier(ActionType.SUSPEND_ACCOUNT) == ApprovalTier.TIER_2_ANALYST
    assert get_approval_tier(ActionType.ISOLATE_HOST) == ApprovalTier.TIER_3_CRITICAL
    assert get_approval_tier(ActionType.SYSTEM_SHUTDOWN) == ApprovalTier.TIER_3_CRITICAL

    with TestClient(app) as client:
        login = client.post("/api/auth/login", json={"username": "tier3_admin", "password": "Tier3Strong!2026"})
        assert login.status_code == 200

        ws = workspace_manager.get_workspace("tierbiz", "Tier Test App")
        alert = Alert(
            attack_type=AttackType.PRIVILEGE_ESCALATION,
            mitre_id="T1068",
            severity=Severity.CRITICAL,
            source_ip="192.168.1.210",
            target="victim_user",
            rule_summary="Privilege elevation to admin",
        )
        ws.alert_queue.add_alert(alert)

        # 1. Tier 3 action WITHOUT confirmed_high_impact=True must be blocked (HTTP 409)
        denied = client.post(
            f"/api/clients/tierbiz/alerts/{alert.id}/action",
            json={
                "action_type": "SYSTEM_SHUTDOWN",
                "target": "production-enclave",
                "reason": "Testing tier 3 gate",
                "confirmed_high_impact": False,
            },
        )
        assert denied.status_code == 409

        # 2. Tier 3 action WITH confirmed_high_impact=True + Override succeeds
        approved = client.post(
            f"/api/clients/tierbiz/alerts/{alert.id}/action",
            json={
                "action_type": "SYSTEM_SHUTDOWN",
                "target": "production-enclave",
                "reason": "Confirmed active root breach",
                "is_override": True,
                "confirmed_high_impact": True,
            },
        )
        assert approved.status_code == 200
        assert approved.json()["result"]["is_override"] is True
        assert "(OVERRIDE)" in approved.json()["alert"]["admin_action"]
        assert client.get("/api/clients/tierbiz/containment/state").json()["system_shutdown"] is True

        # 3. Restore system from lockdown
        restored = client.post("/api/clients/tierbiz/containment/restore-system")
        assert restored.status_code == 200
        assert client.get("/api/clients/tierbiz/containment/state").json()["system_shutdown"] is False

        # 4. Check generic agent activity & UEBA entity endpoints
        assert client.get("/api/clients/tierbiz/agents/activity").status_code == 200
        assert len(client.get("/api/clients/tierbiz/agents/activity").json()["agents"]) == 5
        assert client.get("/api/clients/tierbiz/entities").status_code == 200

    workspace_manager.reset_all()
    ws_manager.reset_connections()
