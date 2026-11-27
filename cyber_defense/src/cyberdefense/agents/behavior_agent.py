"""
Behavior Agent (User & Entity Behavioral Analytics - UEBA)
==========================================================
Monitors user activity and endpoint behavior independently of raw firewall rules.
Determines whether observed activity is normal for a user (reducing false positives)
and tracks compromised or high-risk endpoints and accounts.
"""

from collections import defaultdict
from datetime import datetime
import logging

from cyberdefense.config import settings
from cyberdefense.models import (
    Alert,
    AttackType,
    BehaviorAssessment,
    EntityRisk,
    EntityStatus,
    LogEvent,
    Severity,
)

logger = logging.getLogger("cyberdefense.agents.behavior")


# Known normal baseline profiles for common corporate accounts
DEFAULT_USER_BASELINES: dict[str, dict] = {
    "sarah": {
        "known_ips": {"10.0.0.45"},
        "typical_hours": (8, 20),
        "role": "employee",
        "max_normal_mb": 10.0,
    },
    "john": {
        "known_ips": {"10.0.0.50"},
        "typical_hours": (7, 22),
        "role": "sysadmin",
        "max_normal_mb": 25.0,
    },
    "backup-svc": {
        "known_ips": {"10.0.0.5", "10.0.0.200"},
        "typical_hours": (0, 24),
        "role": "service_account",
        "max_normal_mb": 500.0,
    },
    "internal_worker": {
        "known_ips": {"10.0.0.101", "10.0.0.5"},
        "typical_hours": (0, 24),
        "role": "service_account",
        "max_normal_mb": 50.0,
    },
}


class BehaviorAgent:
    """
    Agent 2: User & Entity Behavior Analyst (UEBA).
    Builds simple, transparent user baselines and tracks high-risk / compromised assets.
    """

    def __init__(self):
        self.name = "BehaviorAgent"
        self.enabled = settings.behavior.enabled
        self._user_ips: dict[str, set[str]] = defaultdict(set)
        self._entities: dict[str, EntityRisk] = {}

    def observe_event(self, event: LogEvent) -> None:
        """Update running behavioral context as telemetry streams in."""
        if not self.enabled:
            return

        user = (event.user or "-").strip()
        if user and user != "-" and event.status == "SUCCESS" and event.source_ip.startswith("10.0.0."):
            self._user_ips[user].add(event.source_ip)

        # Register endpoints in risk registry if not yet tracked
        for host_ip in (event.source_ip, event.dest_ip):
            if host_ip and host_ip != "127.0.0.1" and host_ip not in self._entities:
                self._entities[host_ip] = EntityRisk(
                    entity_id=host_ip,
                    entity_type="HOST",
                    risk_score=0,
                    status=EntityStatus.HEALTHY,
                )

    def assess_alert(self, alert: Alert, is_trusted_asset: bool = False) -> BehaviorAssessment:
        """
        Evaluate whether the flagged activity matches normal behavior for the user/host.
        Returns a plain-English BehaviorAssessment with an anomaly score (0.0 to 1.0).
        """
        user = self._extract_primary_user(alert)
        src_ip = alert.source_ip or "unknown"
        reasons: list[str] = []
        anomaly_score = 0.2

        baseline = DEFAULT_USER_BASELINES.get(user.lower())
        known_ips = set(self._user_ips.get(user, set()))
        if baseline:
            known_ips.update(baseline["known_ips"])

        # 1. Check whether source IP matches user's known workstations or trusted assets
        if is_trusted_asset or (known_ips and src_ip in known_ips):
            reasons.append(f"Source IP {src_ip} matches normal baseline for '{user}'.")
            anomaly_score -= 0.1
        else:
            reasons.append(f"Source IP {src_ip} is unfamiliar / untrusted for user '{user}'.")
            anomaly_score += 0.35

        # 2. Check attack-specific behavioral deviations
        if alert.attack_type == AttackType.BRUTE_FORCE:
            if is_trusted_asset and any(e.status == "SUCCESS" for e in alert.evidence_events):
                reasons.append("Failures followed by clean login from assigned internal workstation (likely typo).")
                anomaly_score = min(anomaly_score, 0.25)
            elif any(e.status == "SUCCESS" for e in alert.evidence_events):
                reasons.append("Unusual authentication failure burst followed by unexpected login success.")
                anomaly_score = max(anomaly_score, 0.90)
            else:
                reasons.append("High-rate login failures deviate sharply from normal user cadence.")
                anomaly_score = max(anomaly_score, 0.70)

        elif alert.attack_type == AttackType.PRIVILEGE_ESCALATION:
            details_text = " ".join(e.details.lower() for e in alert.evidence_events)
            is_routine_update = ("apt update" in details_text or "apt-get" in details_text) and is_trusted_asset
            if is_routine_update:
                reasons.append(f"Routine maintenance command by sysadmin '{user}' on management terminal.")
                anomaly_score = 0.15
            else:
                reasons.append(f"Abnormal administrative elevation attempt for '{user}'.")
                anomaly_score = max(anomaly_score, 0.92)

        elif alert.attack_type == AttackType.DATA_EXFILTRATION:
            mb = alert.rule_metadata.get("megabytes", 0)
            if is_trusted_asset and ("backup" in user.lower() or "10.0.0.200" in alert.target):
                reasons.append(f"Scheduled backup volume ({mb} MB) to trusted internal NAS.")
                anomaly_score = 0.12
            else:
                reasons.append(f"Outbound volume ({mb} MB) far exceeds user baseline transfer limits.")
                anomaly_score = max(anomaly_score, 0.95)

        elif alert.attack_type == AttackType.PORT_SCAN:
            if is_trusted_asset:
                reasons.append("Multi-port probes match authorized internal vulnerability scanner schedule.")
                anomaly_score = 0.15
            else:
                reasons.append("Rapid multi-port probing is abnormal for standard host behavior.")
                anomaly_score = max(anomaly_score, 0.75)

        # 3. Check time-of-day deviation for known employees
        if baseline and alert.evidence_events:
            hour = alert.evidence_events[-1].timestamp.hour
            start_h, end_h = baseline["typical_hours"]
            if not (start_h <= hour <= end_h) and not is_trusted_asset:
                reasons.append(f"Activity occurred outside normal hours ({start_h:02d}:00-{end_h:02d}:00).")
                anomaly_score = min(1.0, anomaly_score + 0.15)

        anomaly_score = round(max(0.0, min(1.0, anomaly_score)), 2)
        is_normal = anomaly_score < 0.40

        summary = (
            f"Normal behavior for '{user}' ({'; '.join(reasons)})"
            if is_normal
            else f"Anomalous behavior for '{user}' ({'; '.join(reasons)})"
        )

        return BehaviorAssessment(
            user=user,
            source_ip=src_ip,
            is_normal=is_normal,
            anomaly_score=anomaly_score,
            baseline_summary=summary,
            reasons=reasons,
        )

    def record_incident_risk(self, alert: Alert, is_false_positive: bool) -> None:
        """Update endpoint and user risk scores so analysts see compromised/high-risk assets."""
        if is_false_positive:
            return

        points_by_severity = {
            Severity.LOW: 10,
            Severity.MEDIUM: 25,
            Severity.HIGH: 45,
            Severity.CRITICAL: 70,
        }
        delta = points_by_severity.get(alert.severity, 25)

        # Track source IP risk
        if alert.source_ip:
            self._bump_entity_risk(
                entity_id=alert.source_ip,
                entity_type="HOST",
                delta=delta,
                reason=f"{alert.attack_type.value}: {alert.rule_summary}",
                compromised=alert.severity == Severity.CRITICAL,
            )

        # Track targeted user risk
        user = self._extract_primary_user(alert)
        if user and user != "-":
            self._bump_entity_risk(
                entity_id=user,
                entity_type="USER",
                delta=delta,
                reason=f"{alert.attack_type.value} involving '{user}'",
                compromised=alert.severity == Severity.CRITICAL,
            )

    def mark_entity_status(self, entity_id: str, status: EntityStatus, reason: str = "") -> None:
        """Update entity status after containment (e.g., ISOLATED or SUSPENDED)."""
        if not entity_id or entity_id == "unknown":
            return
        entity = self._entities.get(entity_id)
        if not entity:
            entity_type = "HOST" if "." in entity_id else "USER"
            entity = EntityRisk(entity_id=entity_id, entity_type=entity_type)
            self._entities[entity_id] = entity
        entity.status = status
        entity.last_seen = datetime.utcnow()
        if reason:
            entity.reasons.append(reason)

    def get_all_entities(self) -> list[EntityRisk]:
        """Return all tracked endpoints and users sorted by highest risk first."""
        return sorted(self._entities.values(), key=lambda e: e.risk_score, reverse=True)

    def get_high_risk_entities(self) -> list[EntityRisk]:
        """Return only elevated, high-risk, compromised, isolated, or suspended entities."""
        return [e for e in self.get_all_entities() if e.risk_score >= 25 or e.status != EntityStatus.HEALTHY]

    def reset(self) -> None:
        """Clear all learned behavioral counters and asset risk scores."""
        self._user_ips.clear()
        self._entities.clear()

    def _bump_entity_risk(self, entity_id: str, entity_type: str, delta: int, reason: str, compromised: bool) -> None:
        entity = self._entities.get(entity_id)
        if not entity:
            entity = EntityRisk(entity_id=entity_id, entity_type=entity_type)
            self._entities[entity_id] = entity

        entity.risk_score = min(100, entity.risk_score + delta)
        entity.alert_count += 1
        entity.last_seen = datetime.utcnow()
        if reason not in entity.reasons:
            entity.reasons.append(reason)

        if entity.status not in (EntityStatus.ISOLATED, EntityStatus.SUSPENDED):
            if compromised or entity.risk_score >= 70:
                entity.status = EntityStatus.COMPROMISED
            elif entity.risk_score >= 45:
                entity.status = EntityStatus.HIGH_RISK
            elif entity.risk_score >= 20:
                entity.status = EntityStatus.ELEVATED

    @staticmethod
    def _extract_primary_user(alert: Alert) -> str:
        for evt in reversed(alert.evidence_events):
            if evt.user and evt.user != "-":
                return evt.user
        meta_user = alert.rule_metadata.get("targeted_user") or alert.rule_metadata.get("user")
        if meta_user:
            return str(meta_user)
        return "-"
