"""
Detective Agent (Network & Log Detection)
=========================================
Monitors incoming network, authentication, privilege, and data-transfer logs.
Flags initial alerts and notifies the Supervisor Agent over the real-time EventBus.
"""

import logging

from cyberdefense.detection import TriggerAgent
from cyberdefense.event_bus import EventBus, bus
from cyberdefense.models import AgentMessage, Alert, LogEvent

logger = logging.getLogger("cyberdefense.agents.detective")


class DetectiveAgent:
    """
    Agent 1: The Detective.
    Inspects normalized LogEvents for suspicious patterns and raises structured Alerts.
    """

    def __init__(self, trigger_agent: TriggerAgent | None = None, event_bus: EventBus | None = None):
        self.name = "DetectiveAgent"
        self.bus = event_bus or bus
        self.trigger_agent = trigger_agent or TriggerAgent(event_bus=self.bus)

    async def inspect_event(self, event: LogEvent) -> list[Alert]:
        """
        Inspect a single telemetry event and return any triggered alerts.

        Future Extension Hook:
          Machine Learning anomaly / threat classification scoring can be combined
          with rule triggers right here before notifying the SupervisorAgent.
        """
        alerts = await self.trigger_agent.handle_log_event(event)

        for alert in alerts:
            msg = AgentMessage(
                sender=self.name,
                recipient="SupervisorAgent",
                topic="detection_flagged",
                summary=(
                    f"Flagged {alert.attack_type.value} ({alert.mitre_id}) from "
                    f"{alert.source_ip}: {alert.rule_summary}"
                ),
                data={
                    "alert_id": alert.id,
                    "attack_type": alert.attack_type.value,
                    "initial_severity": alert.severity.value,
                },
            )
            await self.bus.publish("agent_message", msg.model_dump())

        return alerts

    def reset(self) -> None:
        """Reset sliding-window detection state."""
        self.trigger_agent.reset()
