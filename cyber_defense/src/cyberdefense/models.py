"""
CyberDefense Data Models & Enums
================================
Clean, single-source Pydantic models for the entire CyberDefense multi-agent platform.

Core Data Flow:
  1. LogEvent: Normalized network, auth, or system telemetry event.
  2. Alert: Incident flagged by the Detective Agent (Tier 1 rule engine).
  3. BehaviorAssessment & ThreatIntelResult: Context produced by Behavior & Intel Agents.
  4. InvestigationReport: Plain-English reasoning & prioritized actions from Supervisor/LLM.
  5. AdminAction & ExecutionResult: Tiered containment actions executed & audited.
"""

from datetime import datetime
from enum import Enum
from typing import Any
from uuid import uuid4
from pydantic import BaseModel, Field


# ══════════════════════════════════════════════════════════════════
# 1. TELEMETRY MODELS (Raw Log Events)
# ══════════════════════════════════════════════════════════════════

class EventType(str, Enum):
    """Types of system and network events tracked by CyberDefense."""
    CONNECTION = "CONNECTION"         # TCP/UDP connection attempts (port scans, web traffic)
    AUTH_LOGIN = "AUTH_LOGIN"         # Authentication attempts (SSH, web portal, sudo)
    PRIV_CHANGE = "PRIV_CHANGE"       # Privilege escalation, role change, sudo invocation
    DATA_TRANSFER = "DATA_TRANSFER"   # Data payload transfers and network egress
    SYSTEM_EVENT = "SYSTEM_EVENT"     # General service start/stop or kernel telemetry
    NETWORK_FLOW = "NETWORK_FLOW"     # Network flow summary record (CICIDS / NetFlow)


class Protocol(str, Enum):
    """Network protocols."""
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    LOCAL = "LOCAL"


class LogEvent(BaseModel):
    """Normalized representation of a single telemetry event."""
    id: str = Field(default_factory=lambda: str(uuid4())[:8], description="Unique event identifier")
    timestamp: datetime = Field(default_factory=datetime.utcnow, description="Time of event occurrence")
    source_ip: str = Field(default="127.0.0.1", description="Originating IPv4 or IPv6 address")
    source_port: int = Field(default=0, ge=0, le=65535, description="Source port")
    dest_ip: str = Field(default="127.0.0.1", description="Destination IPv4 or IPv6 address")
    dest_port: int = Field(default=0, ge=0, le=65535, description="Destination port")
    protocol: Protocol = Field(default=Protocol.TCP)
    event_type: EventType = Field(default=EventType.CONNECTION)
    user: str = Field(default="-", description="Targeted or authenticated username")
    status: str = Field(default="SUCCESS", description="SUCCESS, FAILURE, OPEN, CLOSED, or REJECTED")
    bytes_transferred: int = Field(default=0, ge=0, description="Payload volume transferred in bytes")
    details: str = Field(default="", description="Descriptive context or raw message excerpt")
    label: str = Field(default="BENIGN", description="Ground-truth dataset label")
    raw_line: str = Field(default="", description="Original unparsed log string")


# ══════════════════════════════════════════════════════════════════
# 2. DETECTION & AGENT CONTEXT MODELS
# ══════════════════════════════════════════════════════════════════

class AttackType(str, Enum):
    """Categorized attack patterns recognized by Detective Agent rules."""
    PORT_SCAN = "PORT_SCAN"                       # MITRE T1046: Network Service Discovery
    BRUTE_FORCE = "BRUTE_FORCE"                   # MITRE T1110: Credential Access / Password Guessing
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION" # MITRE T1068: Exploitation for Privilege Escalation
    DATA_EXFILTRATION = "DATA_EXFILTRATION"       # MITRE T1041: Exfiltration Over C2 Channel


class Severity(str, Enum):
    """Alert severity levels."""
    LOW = "LOW"             # Benign operational events, false positives, minor warnings
    MEDIUM = "MEDIUM"       # Suspicious activity, early reconnaissance
    HIGH = "HIGH"           # Active credential attacks, brute force attempts
    CRITICAL = "CRITICAL"   # Confirmed host compromise, root escalation, active data theft


class AlertStatus(str, Enum):
    """Lifecycle stages of an alert in the SOC queue."""
    PENDING = "PENDING"             # Newly flagged; awaiting investigation
    INVESTIGATING = "INVESTIGATING" # Currently being analyzed by multi-agent pipeline
    REVIEWED = "REVIEWED"           # Supervisor investigation complete; awaiting human action
    ACTIONED = "ACTIONED"           # Containment action executed
    DISMISSED = "DISMISSED"         # Dismissed as false positive or safe operational activity
    RESOLVED = "RESOLVED"           # Incident resolved and closed


class ApprovalTier(str, Enum):
    """Tiered human-in-the-loop authorization policy."""
    TIER_1_AUTO = "TIER_1_AUTO"         # Low-impact: safe auto-triage or passive logging
    TIER_2_ANALYST = "TIER_2_ANALYST"   # Medium-impact: requires 1-click analyst approval
    TIER_3_CRITICAL = "TIER_3_CRITICAL" # High-impact: requires explicit confirmation gate + reason


class EntityStatus(str, Enum):
    """Risk classification for tracked endpoints and user accounts."""
    HEALTHY = "HEALTHY"
    ELEVATED = "ELEVATED"
    HIGH_RISK = "HIGH_RISK"
    COMPROMISED = "COMPROMISED"
    ISOLATED = "ISOLATED"
    SUSPENDED = "SUSPENDED"


MITRE_MAPPING = {
    AttackType.PORT_SCAN: {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
    },
    AttackType.BRUTE_FORCE: {
        "id": "T1110",
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
    },
    AttackType.PRIVILEGE_ESCALATION: {
        "id": "T1068",
        "name": "Exploitation for Privilege Escalation",
        "tactic": "Privilege Escalation",
    },
    AttackType.DATA_EXFILTRATION: {
        "id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
    },
}


class BehaviorAssessment(BaseModel):
    """UEBA output from the Behavior Agent checking if activity fits normal user baselines."""
    user: str = "-"
    source_ip: str = "127.0.0.1"
    is_normal: bool = True
    anomaly_score: float = Field(default=0.0, ge=0.0, le=1.0)
    baseline_summary: str = ""
    reasons: list[str] = Field(default_factory=list)


class ThreatIntelResult(BaseModel):
    """Threat Intelligence lookup output from the ThreatIntel Agent."""
    ip: str = "127.0.0.1"
    reputation: str = "UNKNOWN"  # MALICIOUS, TRUSTED_INTERNAL, UNKNOWN
    reputation_score: float = Field(default=0.3, ge=0.0, le=1.0)
    feed_source: str = "Local Threat Intel Feed"
    tags: list[str] = Field(default_factory=list)
    summary: str = ""


class EntityRisk(BaseModel):
    """Tracks compromised or high-risk endpoints and user accounts."""
    entity_id: str
    entity_type: str = "HOST"  # HOST or USER
    risk_score: int = Field(default=0, ge=0, le=100)
    status: EntityStatus = EntityStatus.HEALTHY
    alert_count: int = 0
    reasons: list[str] = Field(default_factory=list)
    last_seen: datetime = Field(default_factory=datetime.utcnow)


class AgentMessage(BaseModel):
    """Real-time event-driven communication record between specialized AI agents."""
    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    sender: str
    recipient: str
    topic: str
    summary: str
    data: dict[str, Any] = Field(default_factory=dict)


class Alert(BaseModel):
    """
    Security alert flagged by Detective Agent and enriched by Behavior, ThreatIntel,
    Responder, and Supervisor agents.
    """
    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    attack_type: AttackType
    mitre_id: str
    severity: Severity = Field(default=Severity.MEDIUM)
    status: AlertStatus = Field(default=AlertStatus.PENDING)
    source_ip: str = Field(default="127.0.0.1")
    target: str = Field(default="", description="Target host, IP, or user account")
    rule_summary: str = Field(default="", description="Why Detective Agent flagged this alert")
    rule_metadata: dict[str, Any] = Field(default_factory=dict)
    evidence_events: list[LogEvent] = Field(default_factory=list)

    # Multi-Agent Context & Prioritization
    priority_score: int = Field(default=50, ge=0, le=100, description="Urgency score (higher = handle first)")
    priority_rank: int = Field(default=0, description="1-based urgency rank in active triage queue")
    priority_reason: str = Field(default="", description="Plain-English reason for this urgency rank")
    behavior_assessment: dict[str, Any] | None = None
    threat_intel: dict[str, Any] | None = None
    agent_communications: list[dict[str, Any]] = Field(default_factory=list)

    # Supervisor / LLM Investigation Report
    investigation_report: dict[str, Any] | None = None

    # Tiered Human-in-the-Loop Containment Fields
    admin_action: str | None = None
    admin_notes: str | None = None
    actioned_at: datetime | None = None
    auto_block_at: datetime | None = None


# ══════════════════════════════════════════════════════════════════
# 3. INVESTIGATION & RESPONSE MODELS
# ══════════════════════════════════════════════════════════════════

class ActionType(str, Enum):
    """Supported mitigation and containment response actions."""
    BLOCK_IP = "BLOCK_IP"                         # Tier 2: Block source IP at perimeter firewall
    FORCE_PASSWORD_RESET = "FORCE_PASSWORD_RESET" # Tier 2: Invalidate credentials for compromised user
    SUSPEND_ACCOUNT = "SUSPEND_ACCOUNT"           # Tier 2: Temporarily suspend compromised user account
    KILL_SESSION = "KILL_SESSION"                 # Tier 2: Terminate active SSH/terminal sessions
    QUARANTINE_DATA = "QUARANTINE_DATA"           # Tier 2: Quarantine data files staged for egress
    ISOLATE_HOST = "ISOLATE_HOST"                 # Tier 3: Quarantine host (requires high-impact confirmation)
    SYSTEM_SHUTDOWN = "SYSTEM_SHUTDOWN"           # Tier 3: Emergency system/service shutdown (requires confirmation)
    RATE_LIMIT = "RATE_LIMIT"                     # Tier 1: Apply packet/connection rate limiting
    LOG_ONLY = "LOG_ONLY"                         # Tier 1: Record observation with no disruption
    DISMISS = "DISMISS"                           # Tier 1: Dismiss as safe / false positive


class ActionStatus(str, Enum):
    """Status of an action execution."""
    PENDING = "PENDING"
    EXECUTED = "EXECUTED"
    FAILED = "FAILED"


class RecommendedAction(BaseModel):
    """Specific mitigation action recommended by the Responder / Supervisor Agent."""
    action: ActionType
    priority: int = Field(default=1, description="1 is highest priority")
    reason: str = Field(description="Plain-English justification for why this action is recommended")
    suggested_target: str = Field(default="", description="Target IP, host, or user")
    approval_tier: ApprovalTier = Field(default=ApprovalTier.TIER_2_ANALYST)
    requires_confirmation: bool = Field(default=False)


class InvestigationReport(BaseModel):
    """
    Plain-English threat analysis produced by the Supervisor & LLM Analyst.
    Combines Detective evidence, Behavior baseline, Threat Intel, and Responder plan.
    """
    id: str = Field(default_factory=lambda: f"INV-{uuid4().hex[:6]}")
    alert_id: str
    title: str = Field(description="Incident headline")
    executive_summary: str = Field(description="Plain-English summary of what happened")
    severity: Severity = Field(default=Severity.MEDIUM)
    severity_justification: str = Field(description="Plain-English justification for severity")
    mitre_mapping: str = Field(description="MITRE ATT&CK technique breakdown")
    attack_narrative: str = Field(default="", description="Chronological walkthrough of events")
    correlated_alert_ids: list[str] = Field(default_factory=list)
    verdict: str = Field(default="CONFIRMED_THREAT", description="'CONFIRMED_THREAT', 'FALSE_POSITIVE', or 'PRE_MITIGATED'")
    is_false_positive: bool = Field(default=False)
    confidence_score: float = Field(default=0.9, ge=0.0, le=1.0)
    priority_score: int = Field(default=50, ge=0, le=100)
    priority_reason: str = Field(default="")
    behavior_summary: str = Field(default="")
    threat_intel_summary: str = Field(default="")
    recommended_actions: list[RecommendedAction] = Field(default_factory=list)
    model_used: str = Field(default="ollama/llama3")
    created_at: datetime = Field(default_factory=datetime.utcnow)


class AdminAction(BaseModel):
    """Containment action authorized or overridden by human analyst (or Tier 1 auto)."""
    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    alert_id: str = Field(description="ID of the alert prompting this action")
    action_type: ActionType
    target: str = Field(description="Target IP, user, or host")
    reason: str = Field(default="", description="Justification for the action")
    executed_by: str = Field(default="soc_admin", description="Analyst username or 'supervisor-auto'")
    is_override: bool = Field(default=False, description="True if analyst overrode AI recommendation")
    confirmed_high_impact: bool = Field(default=False, description="Explicit confirmation for Tier 3 critical actions")
    approval_tier: ApprovalTier = Field(default=ApprovalTier.TIER_2_ANALYST)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    status: ActionStatus = Field(default=ActionStatus.PENDING)


class ExecutionResult(BaseModel):
    """Outcome of executing a containment action."""
    action_id: str
    success: bool
    message: str
    target: str
    rule_id: str | None = None
    action_type: str = ""
    approval_tier: str = ""
    is_override: bool = False
    executed_at: datetime = Field(default_factory=datetime.utcnow)
    details: dict[str, Any] = Field(default_factory=dict)
