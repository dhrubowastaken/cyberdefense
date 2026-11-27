"""
CyberDefense Multi-Tenant Workspace Orchestrator
================================================
Creates and manages isolated per-business SOC workspaces.
Each connected business gets its own:
  - EventBus, FirewallSimulator, AlertQueue, and AuditLogger
  - DetectiveAgent, BehaviorAgent (UEBA), ThreatIntelAgent, ResponderAgent, SupervisorAgent
"""

import asyncio
from datetime import datetime, timedelta, timezone
import logging
from pathlib import Path
from typing import Callable

from cyberdefense.agents import (
    BehaviorAgent,
    DetectiveAgent,
    ResponderAgent,
    SupervisorAgent,
    ThreatIntelAgent,
)
from cyberdefense.config import settings
from cyberdefense.event_bus import EventBus
from cyberdefense.models import ActionType, Alert, AlertStatus, LogEvent
from cyberdefense.response import AlertQueue, AuditLogger, FirewallSimulator

logger = logging.getLogger("cyberdefense.core")


class TenantWorkspace:
    """Isolated 5-agent SOC pipeline for a single registered business client."""

    def __init__(self, business_id: str, business_name: str = ""):
        self.business_id = business_id
        self.business_name = business_name or business_id
        self.bus = EventBus()
        self.firewall = FirewallSimulator()
        self.audit_logger = AuditLogger(
            log_path=Path(settings.data.audit_dir) / f"audit_{business_id}.jsonl"
        )
        self.alert_queue = AlertQueue(
            firewall_sim=self.firewall,
            audit_log=self.audit_logger,
            event_bus=self.bus,
        )
        self.behavior_agent = BehaviorAgent()
        self.threat_intel_agent = ThreatIntelAgent()
        self.responder_agent = ResponderAgent()
        self.detective_agent = DetectiveAgent(event_bus=self.bus)
        self.supervisor_agent = SupervisorAgent(
            behavior_agent=self.behavior_agent,
            threat_intel_agent=self.threat_intel_agent,
            responder_agent=self.responder_agent,
            event_bus=self.bus,
            firewall_sim=self.firewall,
        )

        self._background_tasks: set[asyncio.Task] = set()
        self._escalation_tasks: dict[str, asyncio.Task] = {}
        self.bus.subscribe("alert_generated", self._on_alert_generated)
        logger.info(f"[{business_id}] Isolated 5-agent SOC workspace initialized.")

    async def dispatch_event(self, event: LogEvent) -> None:
        """Process incoming telemetry event through containment, UEBA, and detection."""
        is_blocked = (
            self.firewall.is_system_shutdown()
            or self.firewall.is_ip_blocked(event.source_ip)
            or (event.dest_ip != "10.0.0.5" and self.firewall.is_ip_blocked(event.dest_ip))
            or self.firewall.is_host_isolated(event.source_ip)
            or self.firewall.is_host_isolated(event.dest_ip)
            or (event.user != "-" and self.firewall.is_account_suspended(event.user))
        )

        if is_blocked:
            original_status = event.status
            original_details = event.details
            drop_details = (
                f"[FIREWALL PERIMETER DROP] Traffic blocked by active containment for "
                f"{event.source_ip} (user={event.user})"
            )
            event.status = "BLOCKED"
            event.details = drop_details
            await self.bus.publish("log_event", event.model_dump())

            # Restore details briefly so DetectiveAgent still marks pre-mitigated alerts
            event.status = original_status
            event.details = original_details
            await self.detective_agent.inspect_event(event)
            event.status = "BLOCKED"
            event.details = drop_details
            return

        self.behavior_agent.observe_event(event)
        await self.bus.publish("log_event", event.model_dump())
        await self.detective_agent.inspect_event(event)

    async def _on_alert_generated(self, alert: Alert) -> None:
        alert.status = AlertStatus.INVESTIGATING
        self.alert_queue.add_alert(alert)
        if not self.firewall.is_ip_blocked(alert.source_ip) and not self.firewall.is_host_isolated(alert.source_ip):
            self.firewall.set_temp_hold(
                alert.source_ip,
                alert.id,
                f"Temporary hold while AI agents evaluate {alert.attack_type.value}",
            )
            await self.bus.publish("containment_updated", self.firewall.get_containment_state())
        task = asyncio.create_task(self._run_supervisor_coordination(alert))
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)

    async def _run_supervisor_coordination(self, alert: Alert) -> None:
        try:
            await self.supervisor_agent.coordinate_investigation(alert)
            self.firewall.clear_temp_hold(alert.source_ip, alert.id)

            if alert.status in (AlertStatus.DISMISSED, AlertStatus.ACTIONED):
                alert.auto_block_at = None
                self.firewall.clear_soft_hold(alert.source_ip, alert.id)
                self.alert_queue.add_alert(alert)
                await self.bus.publish("containment_updated", self.firewall.get_containment_state())
                await self.bus.publish("alert_investigated", alert)
                return

            timeout_sec = max(1, int(settings.approval.auto_block_timeout_seconds))
            expires_at = datetime.now(timezone.utc) + timedelta(seconds=timeout_sec)
            alert.auto_block_at = expires_at
            if not self.firewall.is_ip_blocked(alert.source_ip) and not self.firewall.is_host_isolated(alert.source_ip):
                self.firewall.set_soft_hold(
                    alert.source_ip,
                    alert.id,
                    expires_at,
                    f"Confirmed {alert.attack_type.value}: awaiting admin decision (auto-block in {timeout_sec}s)",
                )
            self.alert_queue.add_alert(alert)
            await self.bus.publish("containment_updated", self.firewall.get_containment_state())
            await self.bus.publish("alert_investigated", alert)
            self._schedule_auto_block(alert, timeout_sec)
        except Exception as e:
            self.firewall.clear_temp_hold(alert.source_ip, alert.id)
            await self.bus.publish("containment_updated", self.firewall.get_containment_state())
            logger.error(f"[{self.business_id}] Supervisor failed for alert {alert.id}: {e}", exc_info=True)

    def _schedule_auto_block(self, alert: Alert, delay_seconds: int) -> None:
        existing = self._escalation_tasks.pop(alert.id, None)
        if existing and not existing.done():
            existing.cancel()

        async def _auto_block_worker() -> None:
            try:
                await asyncio.sleep(delay_seconds)
                current = self.alert_queue.get_alert(alert.id)
                if not current or current.status != AlertStatus.REVIEWED:
                    self.firewall.clear_soft_hold(alert.source_ip, alert.id)
                    return

                res = await self.alert_queue.take_action(
                    alert_id=current.id,
                    action_type=ActionType.BLOCK_IP,
                    target=current.source_ip,
                    reason=f"Auto-blocked after {delay_seconds}s with no SOC admin response",
                    admin_user="AutoEscalation",
                )
                current.admin_action = "AUTO_BLOCKED_TIMEOUT"
                await self.supervisor_agent._emit_agent_message(
                    alert=current,
                    sender="AutoEscalation",
                    recipient="SOC_Dashboard",
                    topic="auto_block_timeout",
                    summary=f"No admin response within {delay_seconds}s — automatically enforced BLOCK_IP on {current.source_ip} ({res['result']['rule_id']})",
                )
                await self.bus.publish("alert_investigated", current)
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                logger.error(f"[{self.business_id}] Auto-block escalation failed for {alert.id}: {exc}", exc_info=True)
            finally:
                self._escalation_tasks.pop(alert.id, None)

        task = asyncio.create_task(_auto_block_worker())
        self._escalation_tasks[alert.id] = task

    async def wait_for_background_tasks(self) -> None:
        """Await any pending async supervisor investigations (primarily for tests)."""
        if self._background_tasks:
            await asyncio.gather(*list(self._background_tasks), return_exceptions=True)

    def reset_state(self) -> None:
        """Reset all agents, alerts, containment rules, and audit logs for this business."""
        for task in list(self._escalation_tasks.values()):
            if not task.done():
                task.cancel()
        self._escalation_tasks.clear()
        self.detective_agent.reset()
        self.supervisor_agent.reset()
        self.alert_queue.reset()
        self.firewall.reset()
        self.audit_logger.reset()
        logger.info(f"[{self.business_id}] Workspace state reset.")


class TenantManager:
    """Registry managing isolated TenantWorkspace instances keyed by business_id."""

    def __init__(self):
        self.workspaces: dict[str, TenantWorkspace] = {}
        self._on_create_hooks: list[Callable[[TenantWorkspace], None]] = []

    def on_workspace_created(self, hook: Callable[[TenantWorkspace], None]) -> None:
        if hook not in self._on_create_hooks:
            self._on_create_hooks.append(hook)
        for ws in self.workspaces.values():
            hook(ws)

    def get_workspace(self, business_id: str, business_name: str = "") -> TenantWorkspace:
        clean_id = business_id.strip().lower()
        ws = self.workspaces.get(clean_id)
        if ws is None:
            ws = TenantWorkspace(clean_id, business_name=business_name or clean_id)
            self.workspaces[clean_id] = ws
            for hook in self._on_create_hooks:
                hook(ws)
        elif business_name and ws.business_name == ws.business_id:
            ws.business_name = business_name
        return ws

    def reset_all(self) -> None:
        for ws in self.workspaces.values():
            ws.reset_state()
        self.workspaces.clear()


workspace_manager = TenantManager()
