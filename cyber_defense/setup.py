#!/usr/bin/env python3
"""
CyberDefense Interactive Setup Script
=====================================
Run directly with: uv run setup.py
"""

import copy
import os
from pathlib import Path
import sys
import yaml

SRC_DIR = Path(__file__).resolve().parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
CYAN = "\033[96m"
RESET = "\033[0m"

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "config.yaml"
ENV_PATH = BASE_DIR / ".env"

DEFAULT_CONFIG = {
    "project": {"name": "CyberDefense", "version": "0.2.0"},
    "llm": {
        "provider": "gemini",
        "gemini": {"model": "gemini-3-flash-preview", "temperature": 0.2},
        "ollama": {"model": "llama3", "base_url": "http://localhost:11434", "temperature": 0.2},
    },
    "detection": {
        "brute_force": {"enabled": True, "window_seconds": 300, "failed_login_threshold": 5},
        "port_scan": {"enabled": True, "window_seconds": 60, "unique_port_threshold": 10},
        "privilege_escalation": {
            "enabled": True,
            "high_priv_users": ["root", "admin", "SYSTEM", "Administrator"],
            "service_accounts": ["www-data", "apache", "nginx", "httpd", "nobody"],
        },
        "data_exfiltration": {"enabled": True, "window_seconds": 600, "byte_threshold": 104857600},
    },
    "behavior": {"enabled": True},
    "threat_intel": {"enabled": True, "feed_path": "data/threat_intel_feed.json"},
    "approval": {"auto_dismiss_false_positives": True, "require_tier3_confirmation": True},
    "dashboard": {"host": "0.0.0.0", "port": 8000},
    "data": {"log_dir": "data", "audit_dir": "data/audits", "db_path": "cyberdefense.db"},
    "logging": {"level": "INFO"},
}


def banner():
    print(f"\n{CYAN}{BOLD}CYBERDEFENSE // NETWORK MULTI-TENANT SOC SETUP{RESET}\n")


def prompt_choice(question: str, options: list[str], default: int = 0) -> int:
    print(f"\n{BOLD}{question}{RESET}")
    for i, opt in enumerate(options):
        marker = f"{GREEN}→{RESET}" if i == default else " "
        default_tag = f" {DIM}(default){RESET}" if i == default else ""
        print(f"  {marker} {YELLOW}{i + 1}{RESET}. {opt}{default_tag}")
    while True:
        raw = input(f"\n  {DIM}Enter choice [1-{len(options)}] (Enter for default): {RESET}").strip()
        if raw == "":
            return default
        try:
            choice = int(raw)
            if 1 <= choice <= len(options):
                return choice - 1
        except ValueError:
            pass
        print(f"  {RED}Invalid choice. Try again.{RESET}")


def prompt_input(question: str, default: str = "", secret: bool = False) -> str:
    default_display = f" {DIM}[{default}]{RESET}" if default and not secret else ""
    if secret and default:
        masked = default[:4] + "..." + default[-4:] if len(default) > 8 else "****"
        default_display = f" {DIM}[{masked}]{RESET}"
    raw = input(f"  {BOLD}{question}{default_display}: {RESET}").strip()
    return raw if raw else default


def prompt_number(question: str, default: float, min_val: float = 0, max_val: float = float("inf")) -> float:
    while True:
        raw = input(f"  {BOLD}{question} {DIM}[{default}]{RESET}: ").strip()
        if raw == "":
            return default
        try:
            val = float(raw)
            if min_val <= val <= max_val:
                return val
            print(f"  {RED}Value must be between {min_val} and {max_val}.{RESET}")
        except ValueError:
            print(f"  {RED}Invalid number. Try again.{RESET}")


def prompt_yes_no(question: str, default: bool = True) -> bool:
    default_str = "Y/n" if default else "y/N"
    raw = input(f"  {BOLD}{question} {DIM}[{default_str}]{RESET}: ").strip().lower()
    if raw == "":
        return default
    return raw in ("y", "yes", "true", "1")


def section_header(title: str, step: int, total: int):
    print(f"\n{BLUE}{'─' * 60}{RESET}\n{BLUE}{BOLD}  Step {step}/{total}: {title}{RESET}\n{BLUE}{'─' * 60}{RESET}")


def configure_llm(config: dict) -> dict:
    section_header("LLM Investigation Agent", 1, 4)
    provider_idx = prompt_choice(
        "Which LLM provider do you want to use?",
        ["Google Gemini API", "Ollama (Local)", "None (Deterministic fallback analyst)"],
        default=0,
    )
    config["llm"]["provider"] = {0: "gemini", 1: "ollama", 2: "none"}[provider_idx]
    env_vars = {}

    if provider_idx == 0:
        existing_key = os.environ.get("GEMINI_API_KEY", "")
        api_key = prompt_input("Gemini API Key", default=existing_key, secret=True)
        env_vars["GEMINI_API_KEY"] = api_key
        try:
            from cyberdefense.llm import fetch_available_gemini_models
            available_models = fetch_available_gemini_models(api_key, force_refresh=True)
        except Exception:
            available_models = ["gemini-3.5-flash-lite", "gemini-3-flash-preview", "gemini-3.5-flash"]
        choices = [f"{m}" for m in available_models[:4]] + ["Custom model name"]
        model_idx = prompt_choice("Which Gemini model?", choices, default=0)
        config["llm"]["gemini"]["model"] = (
            prompt_input("Custom model name") if model_idx == len(choices) - 1 else available_models[model_idx]
        )
        config["llm"]["gemini"]["temperature"] = prompt_number("Temperature", default=0.2, min_val=0.0, max_val=2.0)
    elif provider_idx == 1:
        config["llm"]["ollama"]["base_url"] = prompt_input("Ollama URL", default="http://localhost:11434")
        env_vars["OLLAMA_BASE_URL"] = config["llm"]["ollama"]["base_url"]
        model_idx = prompt_choice("Which Ollama model?", ["llama3", "mistral", "gemma2", "Custom model name"], default=0)
        models = ["llama3", "mistral", "gemma2", None]
        config["llm"]["ollama"]["model"] = prompt_input("Custom model name") if model_idx == 3 else models[model_idx]
        config["llm"]["ollama"]["temperature"] = prompt_number("Temperature", default=0.2, min_val=0.0, max_val=2.0)

    return env_vars


def configure_detection(config: dict):
    section_header("Detection Thresholds", 2, 4)
    if prompt_yes_no("Use default thresholds?", default=True):
        return
    bf = config["detection"]["brute_force"]
    bf["enabled"] = prompt_yes_no("Enable brute force detection?", default=True)
    if bf["enabled"]:
        bf["window_seconds"] = int(prompt_number("Time window (seconds)", default=300, min_val=30, max_val=3600))
        bf["failed_login_threshold"] = int(prompt_number("Failed login threshold", default=5, min_val=1, max_val=1000))
    ps = config["detection"]["port_scan"]
    ps["enabled"] = prompt_yes_no("Enable port scan detection?", default=True)
    if ps["enabled"]:
        ps["window_seconds"] = int(prompt_number("Time window (seconds)", default=60, min_val=10, max_val=600))
        ps["unique_port_threshold"] = int(prompt_number("Unique ports threshold", default=10, min_val=3, max_val=500))
    config["detection"]["privilege_escalation"]["enabled"] = prompt_yes_no("Enable privilege escalation detection?", default=True)
    dx = config["detection"]["data_exfiltration"]
    dx["enabled"] = prompt_yes_no("Enable data exfiltration detection?", default=True)
    if dx["enabled"]:
        dx["window_seconds"] = int(prompt_number("Time window (seconds)", default=600, min_val=60, max_val=3600))
        dx["byte_threshold"] = int(prompt_number("Outbound threshold (MB)", default=100, min_val=1, max_val=10000) * 1024 * 1024)


def configure_dashboard(config: dict):
    section_header("Dashboard Settings", 3, 4)
    config["dashboard"]["host"] = prompt_input("Dashboard host", default="0.0.0.0")
    config["dashboard"]["port"] = int(prompt_number("Dashboard port", default=8000, min_val=1024, max_val=65535))


def configure_general(config: dict):
    section_header("General Settings", 4, 4)
    idx = prompt_choice("Logging level?", ["DEBUG", "INFO", "WARNING", "ERROR"], default=1)
    config["logging"]["level"] = ["DEBUG", "INFO", "WARNING", "ERROR"][idx]


def main():
    banner()
    if CONFIG_PATH.exists() and "--reset" not in sys.argv:
        if not prompt_yes_no("Reconfigure existing config.yaml?", default=False):
            return

    config = copy.deepcopy(DEFAULT_CONFIG)
    env_vars = configure_llm(config)
    configure_detection(config)
    configure_dashboard(config)
    configure_general(config)

    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        yaml.dump(config, f, default_flow_style=False, sort_keys=False, indent=2)

    existing = {}
    if ENV_PATH.exists():
        for raw in ENV_PATH.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if line and not line.startswith("#") and "=" in line:
                k, _, v = line.partition("=")
                existing[k.strip()] = v.strip()
    existing.update(env_vars)
    with open(ENV_PATH, "w", encoding="utf-8") as f:
        f.write("# CyberDefense Environment Variables (do not commit)\n\n")
        for k, v in existing.items():
            f.write(f"{k}={v}\n" if v else f"# {k}=\n")

    for d in ("data", "data/audits"):
        (BASE_DIR / d).mkdir(parents=True, exist_ok=True)

    print(f"\n{GREEN}Setup complete.{RESET}")
    print("  To start CyberDefense:        uv run run.py")
    print("  To generate new credentials:  uv run generate_credentials.py\n")


if __name__ == "__main__":
    main()
