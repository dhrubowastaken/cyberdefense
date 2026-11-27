"""
CyberDefense Specialized AI Agents Package
==========================================
Clean multi-agent architecture aligned with Design Project-I specifications:
  - DetectiveAgent: Log & network threat detection
  - BehaviorAgent: User & Entity Behavior Analytics (UEBA) + endpoint risk registry
  - ThreatIntelAgent: Threat intelligence IOC & trusted asset lookup
  - ResponderAgent: Action planning & 3-tier human approval policy
  - SupervisorAgent: Real-time coordinator, urgency ranking, and LLM reasoning
"""

from cyberdefense.agents.detective_agent import DetectiveAgent
from cyberdefense.agents.behavior_agent import BehaviorAgent
from cyberdefense.agents.threat_intel_agent import ThreatIntelAgent
from cyberdefense.agents.responder_agent import ResponderAgent, get_approval_tier
from cyberdefense.agents.supervisor_agent import SupervisorAgent

__all__ = [
    "DetectiveAgent",
    "BehaviorAgent",
    "ThreatIntelAgent",
    "ResponderAgent",
    "SupervisorAgent",
    "get_approval_tier",
]
