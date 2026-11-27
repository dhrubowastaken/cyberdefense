"""
CyberDefense Configuration Loader
===================================
Loads settings from config.yaml + .env and exposes them as typed Pydantic models.
Environment variables override config.yaml values for sensitive data (API keys).
"""

import os
import logging
from pathlib import Path
from typing import Literal

import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, Field

_THIS_FILE = Path(__file__).resolve()
PROJECT_ROOT = _THIS_FILE.parent.parent.parent  # src/cyberdefense/config.py -> cyber_defense/
_PROJECT_ROOT = PROJECT_ROOT

CONFIG_PATH = _PROJECT_ROOT / "config.yaml"
ENV_PATH = _PROJECT_ROOT / ".env"

load_dotenv(ENV_PATH)


class GeminiSettings(BaseModel):
    model: str = "gemini-3-flash-preview"
    temperature: float = 0.2
    api_key: str = Field(default="", description="Loaded from GEMINI_API_KEY env var")


class OllamaSettings(BaseModel):
    """Open-source local LLM settings via Ollama (e.g. llama3, mistral, qwen2.5)."""
    model: str = "llama3"
    base_url: str = "http://localhost:11434"
    temperature: float = 0.2


class LLMSettings(BaseModel):
    provider: Literal["gemini", "ollama", "none"] = "gemini"
    gemini: GeminiSettings = GeminiSettings()
    ollama: OllamaSettings = OllamaSettings()


class BruteForceSettings(BaseModel):
    enabled: bool = True
    window_seconds: int = 300
    failed_login_threshold: int = 5


class PortScanSettings(BaseModel):
    enabled: bool = True
    window_seconds: int = 60
    unique_port_threshold: int = 3
    sensitive_probe_threshold: int = 2


class PrivilegeEscalationSettings(BaseModel):
    enabled: bool = True
    high_priv_users: list[str] = ["root", "admin", "SYSTEM", "Administrator"]
    service_accounts: list[str] = ["www-data", "apache", "nginx", "httpd", "nobody"]


class DataExfiltrationSettings(BaseModel):
    enabled: bool = True
    window_seconds: int = 600
    byte_threshold: int = 104857600  # 100MB


class DetectionSettings(BaseModel):
    brute_force: BruteForceSettings = BruteForceSettings()
    port_scan: PortScanSettings = PortScanSettings()
    privilege_escalation: PrivilegeEscalationSettings = PrivilegeEscalationSettings()
    data_exfiltration: DataExfiltrationSettings = DataExfiltrationSettings()


class BehaviorSettings(BaseModel):
    """Settings for the UEBA Behavior Agent."""
    enabled: bool = True


class ThreatIntelSettings(BaseModel):
    """Settings for the Threat Intelligence Agent."""
    enabled: bool = True
    feed_path: str = "data/threat_intel_feed.json"


class ApprovalSettings(BaseModel):
    """Settings for Tiered Human-in-the-Loop Approval."""
    auto_dismiss_false_positives: bool = True
    require_tier3_confirmation: bool = True
    auto_block_timeout_seconds: int = 60


class DashboardSettings(BaseModel):
    host: str = "0.0.0.0"
    port: int = 8000


class DataSettings(BaseModel):
    log_dir: str = "data"
    audit_dir: str = "data/audits"
    db_path: str = "cyberdefense.db"


class LoggingSettings(BaseModel):
    level: str = "INFO"


class ProjectSettings(BaseModel):
    name: str = "CyberDefense"
    version: str = "0.2.0"


class AppConfig(BaseModel):
    """Root configuration model for the entire application."""
    project: ProjectSettings = ProjectSettings()
    llm: LLMSettings = LLMSettings()
    detection: DetectionSettings = DetectionSettings()
    behavior: BehaviorSettings = BehaviorSettings()
    threat_intel: ThreatIntelSettings = ThreatIntelSettings()
    approval: ApprovalSettings = ApprovalSettings()
    dashboard: DashboardSettings = DashboardSettings()
    data: DataSettings = DataSettings()
    logging: LoggingSettings = LoggingSettings()


def load_config(config_path: Path | None = None) -> AppConfig:
    """
    Load configuration from YAML file and environment variables.

    Priority:
      1. Environment variables (highest - API keys and runtime overrides)
      2. config.yaml values
      3. Pydantic defaults
    """
    path = config_path or CONFIG_PATH

    raw_config = {}
    if path.exists():
        with open(path, encoding="utf-8") as f:
            raw_config = yaml.safe_load(f) or {}

    config = AppConfig(**raw_config) if raw_config else AppConfig()

    gemini_key = os.environ.get("GEMINI_API_KEY", "")
    if gemini_key:
        config.llm.gemini.api_key = gemini_key

    ollama_url = os.environ.get("OLLAMA_BASE_URL", "")
    if ollama_url:
        config.llm.ollama.base_url = ollama_url

    # Resolve relative paths against project root
    config.data.log_dir = str(_PROJECT_ROOT / config.data.log_dir)
    config.data.audit_dir = str(_PROJECT_ROOT / config.data.audit_dir)
    if not Path(config.data.db_path).is_absolute():
        config.data.db_path = str(_PROJECT_ROOT / config.data.db_path)
    config.threat_intel.feed_path = str(_PROJECT_ROOT / config.threat_intel.feed_path)

    return config


def setup_logging(config: AppConfig) -> None:
    """Configure readable Python console logging."""
    logging.basicConfig(
        level=getattr(logging, config.logging.level, logging.INFO),
        format="%(asctime)s | %(name)-28s | %(levelname)-8s | %(message)s",
        datefmt="%H:%M:%S",
    )


settings = load_config()
