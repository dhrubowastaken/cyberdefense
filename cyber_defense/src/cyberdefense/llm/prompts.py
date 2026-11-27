"""
CyberDefense LLM Prompt Construction & JSON Parsing
===================================================
Builds plain-English investigation prompts combining Detective evidence,
UEBA user behavior baselines, Threat Intelligence reputation, and related alerts.
"""

import json
import re
from typing import Any

from cyberdefense.models import Alert, LogEvent, BehaviorAssessment, ThreatIntelResult


INVESTIGATION_SYSTEM_PROMPT = """
You are a Senior Security Operations Center (SOC) Analyst collaborating with specialized Detective, User Behavior (UEBA), and Threat Intelligence agents.

Your responsibility is to synthesize all agent findings, SEPARATE GENUINE ATTACKS FROM FALSE POSITIVES, and explain your reasoning in plain, easy-to-read English for human analysts.

FALSE POSITIVE INDICATORS:
- Behavior Agent marks activity as NORMAL for the user AND Threat Intelligence marks the source/destination as a TRUSTED_INTERNAL asset (e.g., authorized backup NAS 10.0.0.200, Nessus scanner 10.0.0.10, employee workstation 10.0.0.45 typo, or routine sysadmin maintenance on 10.0.0.50).
- For FALSE_POSITIVE: set severity to "LOW" and recommend "DISMISS".

TRUE THREAT INDICATORS:
- External, unknown, or untrusted IPs, anomalous user behavior (off-hours, unfamiliar IP, high failure or egress spikes), malicious IOC hits, or unauthorized root/admin privilege escalation.
- IMPORTANT: HTTP enumeration or 404/403 scanning of paths like `/.env`, `/backup.sql`, `/.git/config`, `/admin`, `/wp-admin`, or `/phpmyadmin` is active reconnaissance (`CONFIRMED_THREAT` / T1046) — NEVER misclassify web probes of `/backup.sql` or localhost/LAN sources without a `TRUSTED_INTERNAL` scanner verdict as a scheduled backup or benign activity.
- For CONFIRMED_THREAT: recommend clear prioritized actions from:
  BLOCK_IP, FORCE_PASSWORD_RESET, SUSPEND_ACCOUNT, KILL_SESSION, QUARANTINE_DATA, ISOLATE_HOST, SYSTEM_SHUTDOWN, RATE_LIMIT.

Respond ONLY with valid JSON matching this schema:
{
    "verdict": "CONFIRMED_THREAT|FALSE_POSITIVE",
    "is_false_positive": true|false,
    "title": "Short descriptive incident headline",
    "executive_summary": "1-3 plain-English sentences explaining what happened and whether it is malicious or safe.",
    "severity": "LOW|MEDIUM|HIGH|CRITICAL",
    "severity_justification": "Plain-English explanation referencing IP trust, user behavior baseline, and impact.",
    "mitre_mapping": "MITRE ATT&CK technique IDs (or 'N/A - Benign Operational Activity' if false positive)",
    "attack_narrative": "Short chronological summary of the activity.",
    "recommended_actions": [
        {
            "action": "BLOCK_IP|FORCE_PASSWORD_RESET|SUSPEND_ACCOUNT|ISOLATE_HOST|SYSTEM_SHUTDOWN|KILL_SESSION|RATE_LIMIT|QUARANTINE_DATA|DISMISS",
            "priority": 1,
            "reason": "Plain-English reason why this action is recommended."
        }
    ],
    "correlated_alert_ids": ["id1"]
}
"""


def build_investigation_prompt(
    alert: Alert,
    related_events: list[LogEvent] | None = None,
    other_alerts: list[Alert] | None = None,
    behavior: BehaviorAssessment | None = None,
    threat_intel: ThreatIntelResult | None = None,
) -> str:
    """Format an easy-to-read contextual prompt for the LLM analyst."""
    evidence_lines = []
    for idx, e in enumerate(alert.evidence_events[:12], 1):
        evidence_lines.append(
            f"  {idx}. [{e.timestamp.strftime('%H:%M:%S')}] {e.event_type.value} | "
            f"{e.source_ip}:{e.source_port} -> {e.dest_ip}:{e.dest_port} | "
            f"user='{e.user}' status='{e.status}' | {e.details}"
        )

    related_lines = []
    if related_events:
        for e in related_events[:8]:
            related_lines.append(
                f"  - [{e.timestamp.strftime('%H:%M:%S')}] {e.event_type.value} "
                f"from {e.source_ip} to port {e.dest_port}: {e.details}"
            )

    other_alert_lines = []
    if other_alerts:
        for a in other_alerts:
            if a.id != alert.id:
                other_alert_lines.append(
                    f"  - Alert {a.id} [{a.attack_type.value}]: {a.rule_summary} (Severity: {a.severity.value})"
                )

    behavior_block = "Not yet evaluated."
    if behavior:
        behavior_block = (
            f"Normal for user: {behavior.is_normal} | Anomaly Score: {behavior.anomaly_score:.2f} | "
            f"{behavior.baseline_summary}"
        )

    intel_block = "Not yet evaluated."
    if threat_intel:
        intel_block = (
            f"Reputation: {threat_intel.reputation} (Score: {threat_intel.reputation_score:.2f}) | "
            f"Source: {threat_intel.feed_source} | {threat_intel.summary}"
        )

    prompt = f"""
INVESTIGATE SECURITY ALERT:
----------------------------
Alert ID: {alert.id}
Timestamp: {alert.timestamp.isoformat()}Z
Detected Attack Type: {alert.attack_type.value} (MITRE ID: {alert.mitre_id})
Primary Source IP: {alert.source_ip}
Target: {alert.target}
Detective Rule Flag: {alert.rule_summary}
Detective Metadata: {json.dumps(alert.rule_metadata)}

USER BEHAVIOR AGENT (UEBA):
{behavior_block}

THREAT INTELLIGENCE AGENT:
{intel_block}

FLAGGED EVIDENCE EVENTS ({len(alert.evidence_events)} events):
{chr(10).join(evidence_lines) if evidence_lines else "  No raw events attached."}

SURROUNDING EVENTS FROM SAME SOURCE:
{chr(10).join(related_lines) if related_lines else "  None recorded."}

OTHER RECENT ACTIVE ALERTS:
{chr(10).join(other_alert_lines) if other_alert_lines else "  None active."}

Synthesize these agent findings and produce the JSON investigation report.
"""
    return prompt.strip()


def parse_llm_json_response(raw_text: str) -> dict[str, Any]:
    """Extract and parse JSON from an LLM output string safely."""
    text = raw_text.strip()

    if "```" in text:
        match = re.search(r"```(?:json)?\s*(.*?)\s*```", text, re.DOTALL)
        if match:
            text = match.group(1).strip()

    try:
        return json.loads(text)
    except Exception:
        match = re.search(r"(\{.*\})", text, re.DOTALL)
        if match:
            try:
                return json.loads(match.group(1))
            except Exception:
                pass

        return {
            "title": "Automated Threat Investigation",
            "executive_summary": raw_text[:300],
            "severity": "MEDIUM",
            "severity_justification": "Analysis extracted from raw analyst output.",
            "mitre_mapping": "Generic Tactic",
            "recommended_actions": [
                {"action": "BLOCK_IP", "priority": 1, "reason": "Precautionary mitigation."}
            ],
            "correlated_alert_ids": [],
        }
