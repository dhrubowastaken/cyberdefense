"""
CyberDefense Multi-Tenant SOC Root Package
==========================================
A network-hosted autonomous Security Operations Center (SOAR) platform featuring:
  - SQLite authentication and many-to-many Admin <-> Business access control
  - Per-business isolated Tier 1 detection, UEBA behavior, Threat Intel, Responder, and Supervisor agents
  - Real-time scoped WebSocket containment enforcement & SOC dashboard streaming
"""

from cyberdefense.__main__ import main
from cyberdefense.auth import AuthStore, auth_store
from cyberdefense.main import TenantManager, TenantWorkspace, workspace_manager
from cyberdefense.models import (
    ActionType,
    AdminAction,
    Alert,
    AlertStatus,
    AttackType,
    EventType,
    ExecutionResult,
    InvestigationReport,
    LogEvent,
    Protocol,
    RecommendedAction,
    Severity,
)
from cyberdefense.detection import TriggerAgent
from cyberdefense.agents import SupervisorAgent
from cyberdefense.response import ActionExecutor, AlertQueue, FirewallSimulator
from cyberdefense.server import app

__all__ = [
    "main",
    "AuthStore",
    "auth_store",
    "TenantWorkspace",
    "TenantManager",
    "workspace_manager",
    "LogEvent",
    "EventType",
    "Protocol",
    "Alert",
    "AttackType",
    "Severity",
    "AlertStatus",
    "ActionType",
    "AdminAction",
    "ExecutionResult",
    "InvestigationReport",
    "RecommendedAction",
    "TriggerAgent",
    "SupervisorAgent",
    "AlertQueue",
    "FirewallSimulator",
    "ActionExecutor",
    "app",
]
