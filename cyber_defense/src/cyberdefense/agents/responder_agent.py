"""
Responder Agent (Action Selection & Tiered Human Approval Policy)
=================================================================
Decides appropriate containment responses and assigns each action to an
explicit approval tier:
  - TIER_1_AUTO:     Low impact (auto-dismiss false positives, log-only, low-risk rate limit)
  - TIER_2_ANALYST:  Medium impact (1-click approval: Block IP, Suspend Account, Password Reset)
  - TIER_3_CRITICAL: High impact (requires explicit confirmation gate: Isolate Host, System Shutdown)
"""

import logging

from cyberdefense.models import (
    ActionType,
    Alert,
    ApprovalTier,
    AttackType,
    RecommendedAction,
    Severity,
)

logger = logging.getLogger("cyberdefense.agents.responder")


ACTION_TIER_MAP: dict[ActionType, ApprovalTier] = {
    ActionType.DISMISS: ApprovalTier.TIER_1_AUTO,
    ActionType.LOG_ONLY: ApprovalTier.TIER_1_AUTO,
    ActionType.RATE_LIMIT: ApprovalTier.TIER_1_AUTO,
    ActionType.BLOCK_IP: ApprovalTier.TIER_2_ANALYST,
    ActionType.FORCE_PASSWORD_RESET: ApprovalTier.TIER_2_ANALYST,
    ActionType.SUSPEND_ACCOUNT: ApprovalTier.TIER_2_ANALYST,
    ActionType.KILL_SESSION: ApprovalTier.TIER_2_ANALYST,
    ActionType.QUARANTINE_DATA: ApprovalTier.TIER_2_ANALYST,
    ActionType.ISOLATE_HOST: ApprovalTier.TIER_3_CRITICAL,
    ActionType.SYSTEM_SHUTDOWN: ApprovalTier.TIER_3_CRITICAL,
}


def get_approval_tier(action_type: ActionType) -> ApprovalTier:
    """Return the human-approval tier required for a given ActionType."""
    return ACTION_TIER_MAP.get(action_type, ApprovalTier.TIER_2_ANALYST)


class ResponderAgent:
    """
    Agent 4: The Responder.
    Enriches response recommendations with clear targets and Tiered Approval controls.

    Future Extension Hook:
      Reinforcement Learning (Q-Learning) action scoring and human approve/override
      reward updates plug directly into `plan_responses()` and `record_human_feedback()`.
    """

    def __init__(self):
        self.name = "ResponderAgent"

    def plan_responses(
        self,
        alert: Alert,
        is_false_positive: bool,
        candidate_actions: list[RecommendedAction],
    ) -> list[RecommendedAction]:
        """
        Finalize prioritized, tiered response actions for an alert.
        """
        if is_false_positive:
            return [
                RecommendedAction(
                    action=ActionType.DISMISS,
                    priority=1,
                    reason="Verified false positive / normal user activity. Safe to auto-dismiss.",
                    suggested_target=alert.source_ip,
                    approval_tier=ApprovalTier.TIER_1_AUTO,
                    requires_confirmation=False,
                )
            ]

        enriched: list[RecommendedAction] = []
        seen_actions: set[ActionType] = set()

        for idx, act in enumerate(candidate_actions, start=1):
            if act.action in seen_actions:
                continue
            seen_actions.add(act.action)

            tier = get_approval_tier(act.action)
            target = self._resolve_target(alert, act.action, act.suggested_target)
            enriched.append(
                RecommendedAction(
                    action=act.action,
                    priority=act.priority or idx,
                    reason=act.reason,
                    suggested_target=target,
                    approval_tier=tier,
                    requires_confirmation=(tier == ApprovalTier.TIER_3_CRITICAL),
                )
            )

        # Ensure high-severity compromise alerts always offer appropriate containment options
        if alert.severity == Severity.CRITICAL and ActionType.ISOLATE_HOST not in seen_actions:
            enriched.append(
                RecommendedAction(
                    action=ActionType.ISOLATE_HOST,
                    priority=len(enriched) + 1,
                    reason="Quarantine affected endpoint to prevent lateral movement (Tier 3 confirmation required).",
                    suggested_target=alert.source_ip,
                    approval_tier=ApprovalTier.TIER_3_CRITICAL,
                    requires_confirmation=True,
                )
            )

        if alert.attack_type == AttackType.PRIVILEGE_ESCALATION and ActionType.SUSPEND_ACCOUNT not in seen_actions:
            target_user = self._resolve_target(alert, ActionType.SUSPEND_ACCOUNT, "")
            if target_user and target_user != "-":
                enriched.insert(
                    0,
                    RecommendedAction(
                        action=ActionType.SUSPEND_ACCOUNT,
                        priority=1,
                        reason=f"Suspend account '{target_user}' after unauthorized privilege escalation.",
                        suggested_target=target_user,
                        approval_tier=ApprovalTier.TIER_2_ANALYST,
                        requires_confirmation=False,
                    ),
                )

        if not enriched:
            enriched.append(
                RecommendedAction(
                    action=ActionType.BLOCK_IP,
                    priority=1,
                    reason="Block untrusted source IP at the perimeter firewall.",
                    suggested_target=alert.source_ip,
                    approval_tier=ApprovalTier.TIER_2_ANALYST,
                    requires_confirmation=False,
                )
            )

        # Normalize priorities 1..N
        for idx, item in enumerate(enriched, start=1):
            item.priority = idx

        return enriched

    @staticmethod
    def _resolve_target(alert: Alert, action_type: ActionType, hint: str) -> str:
        """Choose the most accurate target (username for account actions, IP for network actions)."""
        if action_type in (ActionType.SUSPEND_ACCOUNT, ActionType.FORCE_PASSWORD_RESET):
            for evt in reversed(alert.evidence_events):
                if evt.user and evt.user != "-":
                    return evt.user
            meta_user = alert.rule_metadata.get("targeted_user") or alert.rule_metadata.get("user")
            if meta_user:
                return str(meta_user)
            return hint or "admin"

        if action_type == ActionType.SYSTEM_SHUTDOWN:
            return "production-enclave"

        return hint or alert.source_ip or alert.target or "unknown"
