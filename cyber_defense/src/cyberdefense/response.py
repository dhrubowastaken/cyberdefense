"""
CyberDefense Response & Containment Engine
==========================================
Handles active containment controls, tiered human-in-the-loop approval enforcement,
urgency-sorted AlertQueue management, and append-only audit logging.
"""

from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import re
from typing import Any
from uuid import uuid4

from cyberdefense.agents.responder_agent import get_approval_tier
from cyberdefense.config import settings
from cyberdefense.event_bus import EventBus, bus
from cyberdefense.models import (
    ActionStatus,
    ActionType,
    AdminAction,
    Alert,
    AlertStatus,
    ApprovalTier,
    ExecutionResult,
)

logger = logging.getLogger("cyberdefense.response")


# ══════════════════════════════════════════════════════════════════
# 1. CONTAINMENT CONTROLLER (Firewall, Accounts, System Enclave)
# ══════════════════════════════════════════════════════════════════

class FirewallSimulator:
    """Stateful containment controller managing IP blocks, host isolation, account locks, and system shutdown."""

    def __init__(self):
        self._blocked_ips: dict[str, dict[str, Any]] = {}
        self._isolated_hosts: dict[str, dict[str, Any]] = {}
        self._rate_limits: dict[str, dict[str, Any]] = {}
        self._suspended_accounts: dict[str, dict[str, Any]] = {}
        self._temp_holds: dict[str, dict[str, Any]] = {}
        self._soft_holds: dict[str, dict[str, Any]] = {}
        self._system_shutdown: dict[str, Any] | None = None

    def set_temp_hold(self, ip: str, alert_id: str, reason: str = "AI analysis in progress") -> None:
        """Place source IP on temporary security hold during LLM investigation."""
        if not ip or ip in self._blocked_ips or ip in self._isolated_hosts:
            return
        self._temp_holds[ip] = {
            "rule_id": f"HOLD-LLM-{alert_id[:6]}",
            "type": "TEMP_HOLD",
            "target": ip,
            "alert_id": alert_id,
            "reason": reason,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "status": "ACTIVE",
        }

    def clear_temp_hold(self, ip: str, alert_id: str | None = None) -> bool:
        entry = self._temp_holds.get(ip)
        if not entry:
            return False
        if alert_id is None or entry.get("alert_id") == alert_id:
            self._temp_holds.pop(ip, None)
            return True
        return False

    def set_soft_hold(
        self,
        ip: str,
        alert_id: str,
        expires_at: datetime,
        reason: str = "Confirmed threat awaiting admin review",
    ) -> None:
        """Promote IP from LLM temp hold to soft hold with an auto-block deadline."""
        self.clear_temp_hold(ip, alert_id)
        if not ip or ip in self._blocked_ips or ip in self._isolated_hosts:
            return
        self._soft_holds[ip] = {
            "rule_id": f"HOLD-ADMIN-{alert_id[:6]}",
            "type": "SOFT_HOLD",
            "target": ip,
            "alert_id": alert_id,
            "reason": reason,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "expires_at": expires_at.isoformat(),
            "status": "ACTIVE",
        }

    def clear_soft_hold(self, ip: str, alert_id: str | None = None) -> bool:
        entry = self._soft_holds.get(ip)
        if not entry:
            return False
        if alert_id is None or entry.get("alert_id") == alert_id:
            self._soft_holds.pop(ip, None)
            return True
        return False

    def clear_holds_for_ip(self, ip: str) -> bool:
        removed_t = self._temp_holds.pop(ip, None) is not None
        removed_s = self._soft_holds.pop(ip, None) is not None
        return removed_t or removed_s

    def is_ip_temp_held(self, ip: str) -> bool:
        return ip in self._temp_holds

    def is_ip_soft_held(self, ip: str) -> bool:
        return ip in self._soft_holds

    def block_ip(self, ip: str, reason: str = "Automated threat response") -> str:
        """Block all traffic from the specified IP address."""
        self.clear_holds_for_ip(ip)
        rule_id = f"FW-BLK-{uuid4().hex[:6]}"
        entry = {
            "rule_id": rule_id,
            "type": "BLOCK_IP",
            "target": ip,
            "reason": reason,
            "created_at": datetime.utcnow().isoformat(),
            "status": "ACTIVE",
        }
        self._blocked_ips[ip] = entry
        logger.warning(f"[FIREWALL] Rule applied: BLOCK_IP {ip} ({rule_id})")
        return rule_id

    def unblock_ip(self, ip: str) -> bool:
        """Remove an IP block rule and any active hold on that IP."""
        cleared_holds = self.clear_holds_for_ip(ip)
        if ip in self._blocked_ips:
            rule = self._blocked_ips.pop(ip)
            rule["status"] = "REMOVED"
            rule["removed_at"] = datetime.utcnow().isoformat()
            logger.info(f"[FIREWALL] Unblocked IP {ip}")
            return True
        return cleared_holds

    def isolate_host(self, host: str, reason: str = "Host containment") -> str:
        """Isolate a compromised endpoint from the network."""
        self.clear_holds_for_ip(host)
        rule_id = f"FW-ISO-{uuid4().hex[:6]}"
        entry = {
            "rule_id": rule_id,
            "type": "ISOLATE_HOST",
            "target": host,
            "reason": reason,
            "created_at": datetime.utcnow().isoformat(),
            "status": "ACTIVE",
        }
        self._isolated_hosts[host] = entry
        logger.warning(f"[FIREWALL] Rule applied: ISOLATE_HOST {host} ({rule_id})")
        return rule_id

    def rate_limit_ip(self, ip: str, limit_pps: int = 10, reason: str = "Connection throttling") -> str:
        """Enforce connection rate limiting on an IP."""
        rule_id = f"FW-RAT-{uuid4().hex[:6]}"
        entry = {
            "rule_id": rule_id,
            "type": "RATE_LIMIT",
            "target": ip,
            "limit_pps": limit_pps,
            "reason": reason,
            "created_at": datetime.utcnow().isoformat(),
            "status": "ACTIVE",
        }
        self._rate_limits[ip] = entry
        return rule_id

    def suspend_account(self, username: str, reason: str = "Account compromised") -> str:
        """Suspend a compromised user account across connected applications."""
        rule_id = f"ACCT-SUSP-{uuid4().hex[:6]}"
        entry = {
            "rule_id": rule_id,
            "type": "SUSPEND_ACCOUNT",
            "target": username,
            "reason": reason,
            "created_at": datetime.utcnow().isoformat(),
            "status": "ACTIVE",
        }
        self._suspended_accounts[username] = entry
        logger.warning(f"[IDENTITY] Account suspended: {username} ({rule_id})")
        return rule_id

    def unsuspend_account(self, username: str) -> bool:
        """Restore a suspended user account."""
        if username in self._suspended_accounts:
            rule = self._suspended_accounts.pop(username)
            rule["status"] = "REMOVED"
            rule["removed_at"] = datetime.utcnow().isoformat()
            logger.info(f"[IDENTITY] Account restored: {username}")
            return True
        return False

    def trigger_system_shutdown(self, target: str = "production-enclave", reason: str = "Emergency Tier 3 lockdown") -> str:
        """Place protected system/enclave into emergency lockdown mode."""
        rule_id = f"SYS-LOCK-{uuid4().hex[:6]}"
        entry = {
            "rule_id": rule_id,
            "type": "SYSTEM_SHUTDOWN",
            "target": target,
            "reason": reason,
            "created_at": datetime.utcnow().isoformat(),
            "status": "ACTIVE",
        }
        self._system_shutdown = entry
        logger.critical(f"[SYSTEM LOCKDOWN] Emergency shutdown activated for {target} ({rule_id})")
        return rule_id

    def restore_system(self) -> bool:
        """Lift emergency system shutdown mode."""
        if self._system_shutdown:
            self._system_shutdown["status"] = "REMOVED"
            self._system_shutdown["removed_at"] = datetime.utcnow().isoformat()
            self._system_shutdown = None
            logger.info("[SYSTEM LOCKDOWN] Emergency shutdown lifted.")
            return True
        return False

    def is_ip_blocked(self, ip: str) -> bool:
        return ip in self._blocked_ips

    def is_host_isolated(self, host: str) -> bool:
        return host in self._isolated_hosts

    def is_account_suspended(self, username: str) -> bool:
        return username in self._suspended_accounts

    def is_system_shutdown(self) -> bool:
        return self._system_shutdown is not None

    def get_active_rules(self) -> list[dict[str, Any]]:
        """Return all active containment rules across network, identity, holds, and system."""
        rules: list[dict[str, Any]] = []
        rules.extend(self._blocked_ips.values())
        rules.extend(self._isolated_hosts.values())
        rules.extend(self._soft_holds.values())
        rules.extend(self._temp_holds.values())
        rules.extend(self._rate_limits.values())
        rules.extend(self._suspended_accounts.values())
        if self._system_shutdown:
            rules.append(self._system_shutdown)
        return rules

    def get_containment_state(self) -> dict[str, Any]:
        """Return clean snapshot for real-time WebSocket/REST synchronization with external apps."""
        return {
            "blocked_ips": list(self._blocked_ips.keys()),
            "isolated_hosts": list(self._isolated_hosts.keys()),
            "temp_held_ips": list(self._temp_holds.keys()),
            "soft_held_ips": list(self._soft_holds.keys()),
            "soft_holds": {
                ip: {
                    "alert_id": entry["alert_id"],
                    "expires_at": entry["expires_at"],
                    "reason": entry["reason"],
                }
                for ip, entry in self._soft_holds.items()
            },
            "suspended_accounts": list(self._suspended_accounts.keys()),
            "system_shutdown": self.is_system_shutdown(),
            "shutdown_reason": self._system_shutdown.get("reason") if self._system_shutdown else None,
        }

    def reset(self) -> None:
        self._blocked_ips.clear()
        self._isolated_hosts.clear()
        self._rate_limits.clear()
        self._suspended_accounts.clear()
        self._temp_holds.clear()
        self._soft_holds.clear()
        self._system_shutdown = None


firewall = FirewallSimulator()


# ══════════════════════════════════════════════════════════════════
# 2. AUDIT LOGGER (Compliance & Forensics)
# ══════════════════════════════════════════════════════════════════

class AuditLogger:
    """Manages persistent append-only audit trail for every analyst & agent decision."""

    def __init__(self, log_path: str | Path | None = None):
        default_path = Path(settings.data.audit_dir) / "audit_default.jsonl"
        self.path = Path(log_path or default_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._memory_entries: list[dict[str, Any]] = []

    def log_action(self, action: AdminAction, result: ExecutionResult) -> dict[str, Any]:
        """Record an executed mitigation action."""
        entry = {
            "timestamp": datetime.utcnow().isoformat(),
            "action_id": action.id,
            "alert_id": action.alert_id,
            "action_type": action.action_type.value,
            "approval_tier": action.approval_tier.value,
            "is_override": action.is_override,
            "target": action.target,
            "executed_by": action.executed_by,
            "reason": action.reason,
            "success": result.success,
            "message": result.message,
            "rule_id": result.rule_id,
        }
        self._memory_entries.append(entry)

        try:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
        except Exception as e:
            logger.error(f"Failed to append to audit log file: {e}")

        return entry

    def get_recent_entries(self, limit: int = 50) -> list[dict[str, Any]]:
        if not self._memory_entries and self.path.exists():
            try:
                with open(self.path, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            self._memory_entries.append(json.loads(line))
            except Exception as e:
                logger.error(f"Failed to load audit file: {e}")

        return list(reversed(self._memory_entries[-limit:]))

    def reset(self) -> None:
        self._memory_entries.clear()


audit_logger = AuditLogger()


# ══════════════════════════════════════════════════════════════════
# 3. ACTION EXECUTOR (Tiered Mitigation Dispatcher)
# ══════════════════════════════════════════════════════════════════

class ActionExecutor:
    """Enforces Tiered Human Approval rules and executes containment actions."""

    @staticmethod
    async def execute(
        action: AdminAction,
        *,
        firewall_sim: FirewallSimulator | None = None,
        audit_log: AuditLogger | None = None,
        event_bus: EventBus | None = None,
    ) -> ExecutionResult:
        active_firewall = firewall_sim or firewall
        active_audit = audit_log or audit_logger
        active_bus = event_bus or bus

        tier = get_approval_tier(action.action_type)
        action.approval_tier = tier

        # Enforce Tier 3 Critical Gate for high-impact actions (ISOLATE_HOST, SYSTEM_SHUTDOWN)
        if tier == ApprovalTier.TIER_3_CRITICAL and settings.approval.require_tier3_confirmation:
            if not action.confirmed_high_impact:
                raise PermissionError(
                    f"Tier 3 High-Impact Action '{action.action_type.value}' requires explicit human confirmation "
                    f"(confirmed_high_impact=True) before proceeding."
                )

        logger.info(
            f"Executing [{action.action_type.value}] ({tier.value}) on '{action.target}' "
            f"(Alert: {action.alert_id}, Override: {action.is_override})"
        )

        rule_id = None
        success = True
        message = ""

        try:
            if action.action_type == ActionType.BLOCK_IP:
                rule_id = active_firewall.block_ip(action.target, reason=action.reason or "Admin blocked IP")
                message = f"IP address {action.target} blocked at perimeter firewall."

            elif action.action_type == ActionType.ISOLATE_HOST:
                rule_id = active_firewall.isolate_host(action.target, reason=action.reason or "Tier 3 host isolation")
                message = f"Host {action.target} isolated in network quarantine (Tier 3 confirmed)."

            elif action.action_type == ActionType.SUSPEND_ACCOUNT:
                rule_id = active_firewall.suspend_account(action.target, reason=action.reason or "Compromised account suspended")
                message = f"User account '{action.target}' suspended across connected applications."

            elif action.action_type == ActionType.SYSTEM_SHUTDOWN:
                rule_id = active_firewall.trigger_system_shutdown(action.target, reason=action.reason or "Emergency Tier 3 shutdown")
                message = f"Emergency system shutdown activated for '{action.target}' (Tier 3 confirmed)."

            elif action.action_type == ActionType.RATE_LIMIT:
                rule_id = active_firewall.rate_limit_ip(action.target, limit_pps=5, reason=action.reason)
                message = f"Traffic rate limiting enforced on IP {action.target}."

            elif action.action_type == ActionType.FORCE_PASSWORD_RESET:
                rule_id = f"AUTH-RST-{action.id}"
                message = f"Forced password reset issued for user '{action.target}'."

            elif action.action_type == ActionType.KILL_SESSION:
                rule_id = f"SESS-TRM-{action.id}"
                message = f"Active sessions terminated for '{action.target}'."

            elif action.action_type == ActionType.QUARANTINE_DATA:
                rule_id = f"DATA-QRT-{action.id}"
                message = f"Egress files quarantined for target '{action.target}'."

            elif action.action_type == ActionType.LOG_ONLY:
                rule_id = f"LOG-{action.id}"
                message = f"Event recorded for monitoring without service disruption."

            elif action.action_type == ActionType.DISMISS:
                rule_id = f"DISM-{action.id}"
                message = f"Alert {action.alert_id} dismissed as safe or false positive."

            else:
                rule_id = f"GEN-{action.id}"
                message = f"Action {action.action_type.value} executed."

            action.status = ActionStatus.EXECUTED

        except PermissionError:
            raise
        except Exception as e:
            logger.error(f"Action execution error: {e}", exc_info=True)
            success = False
            action.status = ActionStatus.FAILED
            message = f"Execution error: {str(e)}"

        result = ExecutionResult(
            action_id=action.id,
            success=success,
            message=message,
            target=action.target,
            rule_id=rule_id,
            action_type=action.action_type.value,
            approval_tier=tier.value,
            is_override=action.is_override,
            details={"action_type": action.action_type.value, "reason": action.reason},
        )

        active_audit.log_action(action, result)
        await active_bus.publish("action_executed", result)
        await active_bus.publish("containment_updated", active_firewall.get_containment_state())
        return result


# ══════════════════════════════════════════════════════════════════
# 4. PRIORITY-RANKED ALERT QUEUE
# ══════════════════════════════════════════════════════════════════

class AlertQueue:
    """Manages active alerts sorted by urgency/priority so analysts deal with worst threats first."""

    def __init__(
        self,
        firewall_sim: FirewallSimulator | None = None,
        audit_log: AuditLogger | None = None,
        event_bus: EventBus | None = None,
    ):
        self._alerts: dict[str, Alert] = {}
        self._firewall_sim = firewall_sim
        self._audit_log = audit_log
        self._event_bus = event_bus

    def add_alert(self, alert: Alert) -> None:
        self._alerts[alert.id] = alert

    def get_alert(self, alert_id: str) -> Alert | None:
        return self._alerts.get(alert_id)

    def get_all_alerts(self) -> list[Alert]:
        """
        Return alerts sorted by urgency:
          1. Active/pending threats first, ordered by highest priority_score (Rank #1, #2...)
          2. Actioned and dismissed alerts afterward, newest first
        """
        active_statuses = {AlertStatus.PENDING, AlertStatus.INVESTIGATING, AlertStatus.REVIEWED}
        all_items = list(self._alerts.values())

        active = [a for a in all_items if a.status in active_statuses]
        resolved = [a for a in all_items if a.status not in active_statuses]

        active.sort(key=lambda a: (a.priority_score, a.timestamp), reverse=True)
        resolved.sort(key=lambda a: (a.timestamp, a.priority_score), reverse=True)

        for rank, alert in enumerate(active, start=1):
            alert.priority_rank = rank
        for alert in resolved:
            alert.priority_rank = 0

        return active + resolved

    async def take_action(
        self,
        alert_id: str,
        action_type: str | ActionType,
        target: str | None = None,
        reason: str = "",
        admin_user: str = "soc_admin",
        is_override: bool = False,
        confirmed_high_impact: bool = False,
    ) -> dict[str, Any]:
        """Apply an analyst-approved or overridden action to an alert."""
        alert = self.get_alert(alert_id)
        if not alert:
            raise KeyError(f"Alert {alert_id} not found")

        if isinstance(action_type, str):
            clean_type = action_type.strip().upper()
            try:
                act_type = ActionType(clean_type)
            except ValueError:
                act_type = ActionType.DISMISS if "DISMISS" in clean_type else ActionType.BLOCK_IP
        else:
            act_type = action_type

        tgt = self._resolve_action_target(act_type, target, alert)

        # Clear any active holds on this IP/alert before applying human or automated decision
        active_fw = self._firewall_sim or firewall
        active_fw.clear_temp_hold(alert.source_ip, alert.id)
        active_fw.clear_soft_hold(alert.source_ip, alert.id)
        alert.auto_block_at = None

        action = AdminAction(
            alert_id=alert_id,
            action_type=act_type,
            target=tgt,
            reason=reason,
            executed_by=admin_user,
            is_override=is_override,
            confirmed_high_impact=confirmed_high_impact,
            approval_tier=get_approval_tier(act_type),
        )

        result = await ActionExecutor.execute(
            action,
            firewall_sim=self._firewall_sim,
            audit_log=self._audit_log,
            event_bus=self._event_bus,
        )

        alert.admin_action = f"{act_type.value} (OVERRIDE)" if is_override else act_type.value
        alert.admin_notes = reason
        alert.actioned_at = datetime.utcnow()
        alert.status = AlertStatus.DISMISSED if act_type == ActionType.DISMISS else AlertStatus.ACTIONED

        return {
            "alert": alert.model_dump(),
            "result": result.model_dump(),
        }

    @staticmethod
    def _resolve_action_target(act_type: ActionType, target: str | None, alert: Alert) -> str:
        if act_type == ActionType.BLOCK_IP:
            candidate = target or alert.source_ip
            ip_m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", candidate)
            tgt = ip_m.group(0) if ip_m else (alert.source_ip or "unknown")
            if tgt == "10.0.0.5" and alert.source_ip and alert.source_ip != "10.0.0.5":
                tgt = alert.source_ip
            return tgt

        if act_type == ActionType.ISOLATE_HOST:
            candidate = target or alert.source_ip
            ip_m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", candidate)
            return ip_m.group(0) if ip_m else candidate

        if act_type in (ActionType.SUSPEND_ACCOUNT, ActionType.FORCE_PASSWORD_RESET):
            if target and target.strip() and target != "-":
                return target.strip()
            for evt in reversed(alert.evidence_events):
                if evt.user and evt.user != "-":
                    return evt.user
            return alert.target or "unknown"

        if act_type == ActionType.SYSTEM_SHUTDOWN:
            return target or "production-enclave"

        return target or alert.source_ip or alert.target or "unknown"

    def reset(self) -> None:
        self._alerts.clear()


alert_queue = AlertQueue()
