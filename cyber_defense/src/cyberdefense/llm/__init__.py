"""
CyberDefense LLM Subsystem
==========================
Cleanly separates prompt engineering, open-source/cloud LLM providers, and cross-alert correlation.
"""

from cyberdefense.llm.prompts import (
    INVESTIGATION_SYSTEM_PROMPT,
    build_investigation_prompt,
    parse_llm_json_response,
)
from cyberdefense.llm.providers import (
    LLMProvider,
    MockProvider,
    GeminiProvider,
    OllamaProvider,
    fetch_available_gemini_models,
    get_llm_provider,
)
from cyberdefense.llm.correlator import CrossAlertCorrelator

__all__ = [
    "INVESTIGATION_SYSTEM_PROMPT",
    "build_investigation_prompt",
    "parse_llm_json_response",
    "LLMProvider",
    "MockProvider",
    "GeminiProvider",
    "OllamaProvider",
    "fetch_available_gemini_models",
    "get_llm_provider",
    "CrossAlertCorrelator",
]
