"""
Supervisor Agent (Manager AI & Multi-Agent Coordinator)
=====================================================
Coordinates the specialized AI agents in real time over the EventBus:
  1. Receives alert from DetectiveAgent
  2. Gathers ThreatIntelAgent reputation & trusted-asset context
  3. Gathers BehaviorAgent (UEBA) user baseline assessment
  4. Runs CrossAlertCorrelator + LLM reasoning (Ollama / Gemini / Mock)
  5. Requests tiered response options from ResponderAgent
  6. Computes Urgency Priority Score (0-100) so analysts deal with worst threats first
  7. Broadcasts observable agent-to-agent messages and final report to Dashboard
"""

from datetime import datetime
import logging
from typing import Any

from cyberdefense.agents.behavior_agent import BehaviorAgent
from cyberdefense.agents.responder_agent import ResponderAgent
from cyberdefense.agents.threat_intel_agent import ThreatIntelAgent
from cyberdefense.config import settings
from cyberdefense.event_bus import EventBus, bus
from cyberdefense.llm import (
    INVESTIGATION_SYSTEM_PROMPT,
    CrossAlertCorrelator,
    LLMProvider,
    build_investigation_prompt,
    get_llm_provider,
    parse_llm_json_response,
)
from cyberdefense.models import (
    ActionType,
    AgentMessage,
    Alert,
    AlertStatus,
    ApprovalTier,
    BehaviorAssessment,
    InvestigationReport,
    RecommendedAction,
    Severity,
    ThreatIntelResult,
)

logger = logging.getLogger("cyberdefense.agents.supervisor")


class SupervisorAgent:
    """
    Agent 5: The Supervisor (Manager AI).
    Synthesizes findings from all specialized agents, separates false positives,
    ranks threats by urgency, and prepares explainable decisions for human analysts.
    """

    def __init__(
        self,
        provider: LLMProvider | None = None,
        behavior_agent: BehaviorAgent | None = None,
        threat_intel_agent: ThreatIntelAgent | None = None,
        responder_agent: ResponderAgent | None = None,
        event_bus: EventBus | None = None,
        firewall_sim: Any = None,
    ):
        self.name = "SupervisorAgent"
        self.provider = provider or get_llm_provider()
        self.behavior_agent = behavior_agent or BehaviorAgent()
        self.threat_intel_agent = threat_intel_agent or ThreatIntelAgent()
        self.responder_agent = responder_agent or ResponderAgent()
        self.correlator = CrossAlertCorrelator()
        self.bus = event_bus or bus
        self._firewall_sim = firewall_sim
        self._agent_feed: list[AgentMessage] = []

    async def coordinate_investigation(self, alert: Alert) -> InvestigationReport:
        """Run the full collaborative multi-agent workflow for a flagged alert."""
        from cyberdefense.response import firewall
        active_firewall = self._firewall_sim or firewall

        # 0. Fast-path if IP is already blocked in active perimeter rules
        if alert.source_ip and active_firewall.is_ip_blocked(alert.source_ip):
            return await self._handle_pre_mitigated(alert, active_firewall)

        alert.status = AlertStatus.INVESTIGATING
        primary_user = self.behavior_agent._extract_primary_user(alert)

        # Step 1: Consult Threat Intelligence Agent
        intel = self.threat_intel_agent.lookup(
            source_ip=alert.source_ip,
            target=alert.target,
            user=primary_user,
        )
        alert.threat_intel = intel.model_dump()
        await self._emit_agent_message(
            alert=alert,
            sender="ThreatIntelAgent",
            recipient=self.name,
            topic="intel_enriched",
            summary=f"[{intel.reputation}] {intel.summary}",
        )

        # Step 2: Consult User & Entity Behavior Agent (UEBA)
        is_trusted = intel.reputation == "TRUSTED_INTERNAL"
        behavior = self.behavior_agent.assess_alert(alert, is_trusted_asset=is_trusted)
        alert.behavior_assessment = behavior.model_dump()
        await self._emit_agent_message(
            alert=alert,
            sender="BehaviorAgent",
            recipient=self.name,
            topic="behavior_assessed",
            summary=f"[Anomaly {behavior.anomaly_score:.2f}] {behavior.baseline_summary}",
        )

        # Step 3: Correlate across recent alerts & consult LLM reasoning
        correlated_ids = self.correlator.register_alert(alert)
        recent_alerts = self.correlator.get_recent_alerts(limit=5)
        parsed = await self._run_llm_reasoning(alert, recent_alerts, behavior, intel, correlated_ids)

        # Step 4: Synthesize false-positive vs. confirmed-threat decision
        is_fp = self._determine_false_positive(parsed, behavior, intel)
        severity = self._resolve_severity(parsed, alert.severity, is_fp)
        alert.severity = severity

        # Step 5: Consult Responder Agent for Tiered Approval recommendations
        raw_actions = self._parse_candidate_actions(parsed, alert.source_ip)
        planned_actions = self.responder_agent.plan_responses(
            alert=alert,
            is_false_positive=is_fp,
            candidate_actions=raw_actions,
        )
        top_action = planned_actions[0]
        await self._emit_agent_message(
            alert=alert,
            sender="ResponderAgent",
            recipient=self.name,
            topic="containment_planned",
            summary=(
                f"Recommended {top_action.action.value} -> '{top_action.suggested_target}' "
                f"({top_action.approval_tier.value})"
            ),
        )

        # Step 6: Compute Urgency / Priority Score (0-100)
        merged_correlated = list(set(parsed.get("correlated_alert_ids", []) + correlated_ids))
        priority_score, priority_reason = self._compute_priority(
            severity=severity,
            behavior=behavior,
            intel=intel,
            correlated_count=len(merged_correlated),
            is_false_positive=is_fp,
        )
        alert.priority_score = priority_score
        alert.priority_reason = priority_reason

        # Step 7: Build final plain-English InvestigationReport
        verdict = "FALSE_POSITIVE" if is_fp else "CONFIRMED_THREAT"
        report = InvestigationReport(
            alert_id=alert.id,
            title=parsed.get("title", f"Investigation: {alert.attack_type.value}"),
            executive_summary=parsed.get("executive_summary", alert.rule_summary),
            severity=severity,
            severity_justification=parsed.get("severity_justification", priority_reason),
            mitre_mapping=parsed.get("mitre_mapping", alert.mitre_id),
            attack_narrative=parsed.get("attack_narrative", ""),
            correlated_alert_ids=merged_correlated,
            verdict=verdict,
            is_false_positive=is_fp,
            priority_score=priority_score,
            priority_reason=priority_reason,
            behavior_summary=behavior.baseline_summary,
            threat_intel_summary=intel.summary,
            recommended_actions=planned_actions,
            model_used=getattr(self.provider, "model_name", "open-analyst"),
        )

        alert.investigation_report = report.model_dump()
        self.behavior_agent.record_incident_risk(alert, is_false_positive=is_fp)

        # Tier 1 Auto-Triage for verified false positives
        if is_fp and settings.approval.auto_dismiss_false_positives:
            alert.status = AlertStatus.DISMISSED
            alert.admin_action = "AUTO_DISMISSED"
            alert.admin_notes = "Tier 1 Auto-Triage: Behavior + Threat Intel verified benign activity."
        else:
            alert.status = AlertStatus.REVIEWED

        await self._emit_agent_message(
            alert=alert,
            sender=self.name,
            recipient="SOC_Dashboard",
            topic="supervisor_decision",
            summary=(
                f"Verdict={verdict} | Urgency={priority_score}/100 | "
                f"Suggested={top_action.action.value} ({top_action.approval_tier.value})"
            ),
        )

        await self.bus.publish("alert_investigated", alert)
        return report

    async def _handle_pre_mitigated(self, alert: Alert, firewall: Any) -> InvestigationReport:
        rule_entry = firewall._blocked_ips.get(alert.source_ip, {})
        rule_id = rule_entry.get("rule_id", "ACTIVE-RULE")
        correlated = self.correlator.register_alert(alert)

        report = InvestigationReport(
            alert_id=alert.id,
            title=f"Pre-Mitigated Incident: Source IP {alert.source_ip} Already Blocked",
            executive_summary=(
                f"Traffic from {alert.source_ip} matched {alert.attack_type.value}, "
                f"but active firewall rule {rule_id} already dropped it at ingress."
            ),
            severity=Severity.LOW,
            severity_justification=f"Neutralized by active rule {rule_id}.",
            mitre_mapping=f"{alert.mitre_id} (Pre-Mitigated)",
            correlated_alert_ids=correlated,
            verdict="PRE_MITIGATED",
            is_false_positive=False,
            priority_score=5,
            priority_reason="Already contained by perimeter firewall.",
            recommended_actions=[
                RecommendedAction(
                    action=ActionType.BLOCK_IP,
                    priority=1,
                    reason=f"Already blocked by rule {rule_id}.",
                    suggested_target=alert.source_ip,
                    approval_tier=ApprovalTier.TIER_1_AUTO,
                )
            ],
            model_used="firewall-containment-cache",
        )

        alert.investigation_report = report.model_dump()
        alert.severity = Severity.LOW
        alert.priority_score = 5
        alert.priority_reason = "Already blocked at perimeter."
        alert.status = AlertStatus.ACTIONED
        alert.admin_action = "ALREADY_BLOCKED"
        alert.admin_notes = f"Pre-mitigated: Source IP {alert.source_ip} is already blocked by active rule {rule_id}."
        alert.actioned_at = datetime.utcnow()

        await self.bus.publish("alert_investigated", alert)
        return report

    async def _run_llm_reasoning(
        self,
        alert: Alert,
        recent_alerts: list[Alert],
        behavior: BehaviorAssessment,
        intel: ThreatIntelResult,
        correlated_ids: list[str],
    ) -> dict[str, Any]:
        prompt = build_investigation_prompt(
            alert=alert,
            related_events=alert.evidence_events,
            other_alerts=recent_alerts,
            behavior=behavior,
            threat_intel=intel,
        )
        try:
            raw_response = await self.provider.generate_investigation(
                prompt=prompt,
                system_prompt=INVESTIGATION_SYSTEM_PROMPT,
            )
            return parse_llm_json_response(raw_response)
        except Exception as e:
            logger.error(f"LLM investigation error: {e}", exc_info=True)
            return {
                "title": f"Incident Investigation: {alert.attack_type.value}",
                "executive_summary": alert.rule_summary,
                "severity": alert.severity.value,
                "severity_justification": "Automated rule detection crossed threshold.",
                "mitre_mapping": alert.mitre_id,
                "recommended_actions": [{"action": "BLOCK_IP", "priority": 1, "reason": "Precautionary block."}],
                "correlated_alert_ids": correlated_ids,
            }

    @staticmethod
    def _determine_false_positive(
        parsed: dict[str, Any],
        behavior: BehaviorAssessment,
        intel: ThreatIntelResult,
    ) -> bool:
        """Combine LLM verdict with UEBA + Threat Intel grounding."""
        llm_fp = bool(parsed.get("is_false_positive", False) or parsed.get("verdict") == "FALSE_POSITIVE")
        if intel.reputation == "MALICIOUS":
            return False
        if behavior.is_normal and intel.reputation == "TRUSTED_INTERNAL":
            return True
        # Guard against LLM false negatives when UEBA sees strong anomaly from an untrusted source
        if not behavior.is_normal and behavior.anomaly_score >= 0.65 and intel.reputation != "TRUSTED_INTERNAL":
            return False
        return llm_fp

    @staticmethod
    def _resolve_severity(parsed: dict[str, Any], fallback: Severity, is_false_positive: bool) -> Severity:
        if is_false_positive:
            return Severity.LOW
        sev_str = str(parsed.get("severity", fallback.value)).upper()
        try:
            return Severity(sev_str)
        except ValueError:
            return fallback

    @staticmethod
    def _parse_candidate_actions(parsed: dict[str, Any], default_ip: str) -> list[RecommendedAction]:
        actions: list[RecommendedAction] = []
        for act in parsed.get("recommended_actions", []):
            act_str = str(act.get("action", "BLOCK_IP")).upper()
            try:
                act_type = ActionType(act_str)
            except ValueError:
                act_type = ActionType.BLOCK_IP
            actions.append(
                RecommendedAction(
                    action=act_type,
                    priority=int(act.get("priority", 1)),
                    reason=act.get("reason", "Recommended containment action."),
                    suggested_target=default_ip,
                )
            )
        return actions

    @staticmethod
    def _compute_priority(
        severity: Severity,
        behavior: BehaviorAssessment,
        intel: ThreatIntelResult,
        correlated_count: int,
        is_false_positive: bool,
    ) -> tuple[int, str]:
        """Compute an intuitive 0-100 urgency score and plain-English explanation."""
        if is_false_positive:
            return 5, "Low urgency: verified benign operational activity (False Positive)."

        sev_base = {
            Severity.CRITICAL: 55,
            Severity.HIGH: 40,
            Severity.MEDIUM: 25,
            Severity.LOW: 10,
        }.get(severity, 25)

        behavior_pts = round(behavior.anomaly_score * 20)
        intel_pts = round(intel.reputation_score * 15)
        chain_pts = 10 if correlated_count > 0 else 0

        score = min(100, sev_base + behavior_pts + intel_pts + chain_pts)
        factors = [
            f"Severity={severity.value} (+{sev_base})",
            f"Behavior Anomaly={behavior.anomaly_score:.2f} (+{behavior_pts})",
            f"Threat Intel={intel.reputation} (+{intel_pts})",
        ]
        if chain_pts:
            factors.append(f"Correlated Chain ({correlated_count} linked) (+{chain_pts})")

        return score, " · ".join(factors)

    async def _emit_agent_message(
        self,
        alert: Alert,
        sender: str,
        recipient: str,
        topic: str,
        summary: str,
    ) -> None:
        msg = AgentMessage(
            sender=sender,
            recipient=recipient,
            topic=topic,
            summary=summary,
            data={"alert_id": alert.id},
        )
        dump = msg.model_dump()
        alert.agent_communications.append(dump)
        self._agent_feed.append(msg)
        if len(self._agent_feed) > 100:
            self._agent_feed.pop(0)
        await self.bus.publish("agent_message", dump)

    def get_recent_agent_messages(self, limit: int = 30) -> list[dict[str, Any]]:
        """Return recent inter-agent messages for dashboard coordination display."""
        return [m.model_dump() for m in self._agent_feed[-limit:]]

    def reset(self) -> None:
        """Reset coordinator, behavior baselines, and message history."""
        self.correlator.reset()
        self.behavior_agent.reset()
        self._agent_feed.clear()
