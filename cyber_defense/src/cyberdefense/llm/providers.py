"""
CyberDefense Open-Source & Cloud LLM Providers
==============================================
Supports:
  - OllamaProvider: 100% open-source local AI agents (Llama 3, Mistral, Qwen, DeepSeek)
  - GeminiProvider: Google Gemini API with automatic fallback
  - MockProvider: Fast, deterministic offline analyst for tests and demos without API keys
"""

from abc import ABC, abstractmethod
from datetime import datetime, timedelta
import asyncio
import json
import logging
import os
from pathlib import Path

import httpx

from cyberdefense.config import settings

logger = logging.getLogger("cyberdefense.llm.providers")

CACHE_FILE = Path(settings.data.log_dir) / ".gemini_models_cache.json"
CACHE_TTL = timedelta(hours=12)

DEFAULT_FALLBACK_MODELS = [
    "gemini-3.5-flash-lite",
    "gemini-3-flash-preview",
    "gemini-3.8-flash",
    "gemini-flash-latest",
]


def fetch_available_gemini_models(api_key: str, force_refresh: bool = False) -> list[str]:
    """Query Google Gemini API for available models, caching results locally."""
    if not api_key or len(api_key.strip()) < 10:
        return DEFAULT_FALLBACK_MODELS

    if not force_refresh and CACHE_FILE.exists():
        try:
            with open(CACHE_FILE, "r", encoding="utf-8") as f:
                cached = json.load(f)
                cached_time = datetime.fromisoformat(cached.get("timestamp", "2000-01-01"))
                if datetime.utcnow() - cached_time < CACHE_TTL:
                    models = cached.get("models", [])
                    if models:
                        return models
        except Exception:
            pass

    try:
        from google import genai
        client = genai.Client(api_key=api_key)
        all_models = client.models.list()

        discovered: list[str] = []
        for m in all_models:
            name = m.name.replace("models/", "")
            name_lower = name.lower()
            is_retired = any(ret in name_lower for ret in ("2.0", "2.5", "1.5", "1.0"))
            is_non_chat = any(skip in name_lower for skip in ("image", "tts", "embedding", "audio", "customtools"))
            if not is_retired and not is_non_chat and "gemini" in name_lower:
                discovered.append(name)

        if discovered:
            discovered.sort(key=lambda x: ("preview" in x, "flash" in x), reverse=True)
            try:
                CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
                with open(CACHE_FILE, "w", encoding="utf-8") as f:
                    json.dump({"timestamp": datetime.utcnow().isoformat(), "models": discovered}, f, indent=2)
            except Exception:
                pass
            return discovered
    except Exception as e:
        logger.debug(f"Failed to fetch models from Gemini API: {e}")

    return DEFAULT_FALLBACK_MODELS


class LLMProvider(ABC):
    """Abstract base class for all threat investigation LLM backends."""

    model_name: str = "base-llm"

    @abstractmethod
    async def generate_investigation(self, prompt: str, system_prompt: str) -> str:
        """Analyze prompt and return raw JSON investigation report."""


class MockProvider(LLMProvider):
    """
    Deterministic offline SOC analyst.
    Uses Threat Intel + UEBA context present in the prompt (plus clear scenario rules)
    to generate consistent, explainable JSON reports with zero external calls.
    """

    def __init__(self):
        self.model_name = "open-mock-analyst"

    async def generate_investigation(self, prompt: str, system_prompt: str) -> str:
        primary_section = prompt.split("OTHER RECENT ACTIVE ALERTS:")[0]
        text = primary_section.lower()

        # Check explicit false-positive / benign signals ONLY when context matches known trusted baselines
        if "data_exfiltration" in text and ("backup-svc" in text or "10.0.0.200" in text):
            return json.dumps({
                "verdict": "FALSE_POSITIVE",
                "is_false_positive": True,
                "title": "False Positive: Scheduled Database Backup Synchronization",
                "executive_summary": (
                    "High outbound volume from 10.0.0.5 to internal storage NAS 10.0.0.200 under 'backup-svc'. "
                    "Verified as normal behavior and a trusted internal destination."
                ),
                "severity": "LOW",
                "severity_justification": "LOW: Traffic stays inside the trusted management subnet and matches normal backup behavior.",
                "mitre_mapping": "N/A - Benign Operational Activity",
                "attack_narrative": "Scheduled database backup synchronized to internal NAS.",
                "recommended_actions": [
                    {"action": "DISMISS", "priority": 1, "reason": "Authorized backup job. Dismiss automatically."}
                ],
                "correlated_alert_ids": [],
            })

        if "brute_force" in text and ("10.0.0.45" in text or ("sarah" in text and "normal for user: true" in text)):
            return json.dumps({
                "verdict": "FALSE_POSITIVE",
                "is_false_positive": True,
                "title": "False Positive: Legitimate Employee Authentication Typo",
                "executive_summary": (
                    "Repeated login failures for user 'sarah' from assigned workstation 10.0.0.45 followed by success. "
                    "Consistent with a human password typo during normal working hours."
                ),
                "severity": "LOW",
                "severity_justification": "LOW: Trusted employee workstation and normal baseline behavior.",
                "mitre_mapping": "N/A - Human User Typo",
                "attack_narrative": "Employee mistyped password briefly before logging in cleanly.",
                "recommended_actions": [
                    {"action": "DISMISS", "priority": 1, "reason": "Normal employee typo from trusted workstation."}
                ],
                "correlated_alert_ids": [],
            })

        if "port_scan" in text and ("10.0.0.10" in text or ("nessus" in text and "trusted_internal" in text)):
            return json.dumps({
                "verdict": "FALSE_POSITIVE",
                "is_false_positive": True,
                "title": "False Positive: Authorized Internal Vulnerability Scan",
                "executive_summary": (
                    "Port discovery triggered by trusted internal security scanner 10.0.0.10 (Nessus/Qualys). "
                    "Matches scheduled compliance scanning baseline."
                ),
                "severity": "LOW",
                "severity_justification": "LOW: Source IP is whitelisted in the Threat Intelligence trusted asset registry.",
                "mitre_mapping": "N/A - Authorized Security Audit",
                "attack_narrative": "Periodic compliance port scan from internal scanner asset.",
                "recommended_actions": [
                    {"action": "DISMISS", "priority": 1, "reason": "Whitelisted vulnerability scanner. Safe to dismiss."}
                ],
                "correlated_alert_ids": [],
            })

        if "privilege_escalation" in text and (
            ("apt update" in text or "apt-get" in text) and ("10.0.0.50" in text or "trusted_internal" in text)
        ):
            return json.dumps({
                "verdict": "FALSE_POSITIVE",
                "is_false_positive": True,
                "title": "False Positive: Authorized System Administrator Maintenance",
                "executive_summary": (
                    "Sudo privilege command triggered by authorized sysadmin 'john' on management terminal 10.0.0.50 "
                    "running routine package updates."
                ),
                "severity": "LOW",
                "severity_justification": "LOW: Trusted sysadmin terminal and normal maintenance command.",
                "mitre_mapping": "N/A - Legitimate System Administration",
                "attack_narrative": "Authorized maintenance command executed via sudo.",
                "recommended_actions": [
                    {"action": "DISMISS", "priority": 1, "reason": "Routine sysadmin update. Safe to dismiss."}
                ],
                "correlated_alert_ids": [],
            })

        # True Threats
        if "brute_force" in text or "login" in text or "password" in text:
            if "compromise" in text or "success" in text:
                return json.dumps({
                    "verdict": "CONFIRMED_THREAT",
                    "is_false_positive": False,
                    "title": "Coordinated Credential Breach & Account Compromise",
                    "executive_summary": (
                        "An untrusted source achieved a successful login immediately following repeated failed password attempts. "
                        "Account access is likely compromised and requires urgent containment."
                    ),
                    "severity": "CRITICAL",
                    "severity_justification": "CRITICAL: Password guessing succeeded, giving the attacker authenticated access.",
                    "mitre_mapping": "T1110.001 (Password Guessing) -> T1078 (Valid Accounts)",
                    "attack_narrative": "Rapid failed login attempts followed by successful credential match.",
                    "recommended_actions": [
                        {"action": "BLOCK_IP", "priority": 1, "reason": "Block attacker IP at perimeter immediately."},
                        {"action": "SUSPEND_ACCOUNT", "priority": 2, "reason": "Suspend compromised account until verified."},
                        {"action": "FORCE_PASSWORD_RESET", "priority": 3, "reason": "Rotate exposed credentials."},
                    ],
                    "correlated_alert_ids": [],
                })

            return json.dumps({
                "verdict": "CONFIRMED_THREAT",
                "is_false_positive": False,
                "title": "Targeted Authentication Brute Force Activity",
                "executive_summary": (
                    "High-velocity login failures detected from an untrusted IP address. "
                    "Behavior deviates from normal login baselines and indicates automated password guessing."
                ),
                "severity": "HIGH",
                "severity_justification": "HIGH: Repeated external authentication failures exceed safe thresholds.",
                "mitre_mapping": "T1110.001 (Brute Force: Password Guessing)",
                "attack_narrative": "Automated dictionary login probes from external source.",
                "recommended_actions": [
                    {"action": "BLOCK_IP", "priority": 1, "reason": "Stop brute force traffic at the perimeter firewall."},
                    {"action": "RATE_LIMIT", "priority": 2, "reason": "Throttle further login attempts from this source."},
                ],
                "correlated_alert_ids": [],
            })

        if "port_scan" in text or "probe" in text:
            return json.dumps({
                "verdict": "CONFIRMED_THREAT",
                "is_false_positive": False,
                "title": "Network Service Discovery & Port Reconnaissance",
                "executive_summary": (
                    "Systematic probing across multiple TCP ports from an untrusted source IP. "
                    "The actor is mapping exposed services prior to exploitation."
                ),
                "severity": "MEDIUM",
                "severity_justification": "MEDIUM: Reconnaissance phase activity from an untrusted host.",
                "mitre_mapping": "T1046 (Network Service Discovery)",
                "attack_narrative": "Sequential connection probes targeting SSH, web, and database ports.",
                "recommended_actions": [
                    {"action": "BLOCK_IP", "priority": 1, "reason": "Proactively drop traffic from reconnaissance host."},
                    {"action": "RATE_LIMIT", "priority": 2, "reason": "Throttle connection probes from this source."},
                ],
                "correlated_alert_ids": [],
            })

        if "privilege" in text or "sudo" in text:
            return json.dumps({
                "verdict": "CONFIRMED_THREAT",
                "is_false_positive": False,
                "title": "Unauthorized Privilege Escalation to Admin/Root",
                "executive_summary": (
                    "Unauthorized elevation to administrative privileges detected outside normal user behavior. "
                    "Host integrity is at severe risk."
                ),
                "severity": "CRITICAL",
                "severity_justification": "CRITICAL: Unauthorized root/admin elevation grants full control over system assets.",
                "mitre_mapping": "T1068 (Exploitation for Privilege Escalation)",
                "attack_narrative": "Unprivileged or service account elevated permissions to administrative level.",
                "recommended_actions": [
                    {"action": "SUSPEND_ACCOUNT", "priority": 1, "reason": "Lock the escalated account immediately."},
                    {"action": "ISOLATE_HOST", "priority": 2, "reason": "Quarantine the affected host (Tier 3 confirmation required)."},
                    {"action": "KILL_SESSION", "priority": 3, "reason": "Terminate active privileged sessions."},
                ],
                "correlated_alert_ids": [],
            })

        if "exfil" in text or "transfer" in text:
            return json.dumps({
                "verdict": "CONFIRMED_THREAT",
                "is_false_positive": False,
                "title": "Mass Unauthorized Outbound Data Exfiltration",
                "executive_summary": (
                    "Abnormal high-volume outbound transfer detected to an untrusted destination. "
                    "Strongly indicates bulk exfiltration of sensitive records."
                ),
                "severity": "CRITICAL",
                "severity_justification": "CRITICAL: Massive outbound transfer far exceeds baseline volume and threatens sensitive data.",
                "mitre_mapping": "T1041 (Exfiltration Over C2 Channel)",
                "attack_narrative": "Bulk staging and high-volume outbound transfer to external IP.",
                "recommended_actions": [
                    {"action": "BLOCK_IP", "priority": 1, "reason": "Sever external transfer channel immediately."},
                    {"action": "ISOLATE_HOST", "priority": 2, "reason": "Isolate compromised endpoint (Tier 3 confirmation required)."},
                ],
                "correlated_alert_ids": [],
            })

        return json.dumps({
            "verdict": "CONFIRMED_THREAT",
            "is_false_positive": False,
            "title": "Suspicious Security Anomaly Detected",
            "executive_summary": "Telemetry deviated from normal behavioral baselines and triggered security inspection.",
            "severity": "MEDIUM",
            "severity_justification": "MEDIUM: Unclassified anomaly requiring analyst triage.",
            "mitre_mapping": "T1204 (User Execution) / Generic Discovery",
            "attack_narrative": "Abnormal network or user event flagged by detection pipeline.",
            "recommended_actions": [
                {"action": "BLOCK_IP", "priority": 1, "reason": "Block suspicious IP while triaging."}
            ],
            "correlated_alert_ids": [],
        })


class GeminiProvider(LLMProvider):
    """Cloud LLM reasoning via Google Gemini API (with graceful local fallback)."""

    def __init__(self, api_key: str | None = None, model: str | None = None):
        self.api_key = api_key or settings.llm.gemini.api_key or os.environ.get("GEMINI_API_KEY", "")
        configured_model = model or settings.llm.gemini.model or "gemini-3-flash-preview"
        self._fallback = MockProvider()
        self._client = None

        if self.api_key:
            try:
                from google import genai
                self._client = genai.Client(api_key=self.api_key)
                self.model_name = configured_model
                logger.info(f"Initialized Gemini Client with model '{self.model_name}'")
            except Exception as e:
                logger.warning(f"Gemini initialization failed ({e}). Using local fallback.")
                self.model_name = configured_model
        else:
            self.model_name = configured_model
            logger.info("No GEMINI_API_KEY configured; using local fallback analyst.")

    async def generate_investigation(self, prompt: str, system_prompt: str) -> str:
        if not self._client:
            return await self._fallback.generate_investigation(prompt, system_prompt)

        from google.genai import types

        for attempt in range(2):
            try:
                response = await asyncio.wait_for(
                    self._client.aio.models.generate_content(
                        model=self.model_name,
                        contents=prompt,
                        config=types.GenerateContentConfig(
                            system_instruction=system_prompt,
                            temperature=settings.llm.gemini.temperature,
                            response_mime_type="application/json",
                        ),
                    ),
                    timeout=8.0,
                )
                if response and response.text:
                    return response.text
            except Exception as e:
                logger.warning(f"Gemini attempt {attempt + 1} failed: {str(e)[:120]}")
                if attempt == 0:
                    await asyncio.sleep(0.5)

        return await self._fallback.generate_investigation(prompt, system_prompt)


class OllamaProvider(LLMProvider):
    """
    Open-Source Local AI Agent Provider powered by Ollama.
    Runs models like llama3, mistral, or qwen2.5 100% locally and privately.
    """

    def __init__(self, model: str | None = None, base_url: str | None = None):
        self.model = model or settings.llm.ollama.model or "llama3"
        self.base_url = (base_url or settings.llm.ollama.base_url or "http://localhost:11434").rstrip("/")
        self.model_name = f"ollama/{self.model}"
        self._fallback = MockProvider()

    async def generate_investigation(self, prompt: str, system_prompt: str) -> str:
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                res = await client.post(
                    f"{self.base_url}/api/chat",
                    json={
                        "model": self.model,
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": prompt},
                        ],
                        "format": "json",
                        "stream": False,
                    },
                )
                if res.status_code == 200:
                    data = res.json()
                    return data.get("message", {}).get("content", "{}")

                logger.warning(f"Ollama returned HTTP {res.status_code}. Falling back to local analyst.")
                return await self._fallback.generate_investigation(prompt, system_prompt)
        except Exception as e:
            logger.info(f"Ollama server not running at {self.base_url} ({e}). Using local analyst fallback.")
            return await self._fallback.generate_investigation(prompt, system_prompt)


def get_llm_provider(provider_name: str | None = None) -> LLMProvider:
    """Return the configured LLMProvider instance (defaults to settings)."""
    name = (provider_name or settings.llm.provider or "ollama").lower()
    if name == "ollama":
        return OllamaProvider()
    if name == "gemini":
        return GeminiProvider()
    if name in ("none", "mock"):
        return MockProvider()
    return OllamaProvider()
