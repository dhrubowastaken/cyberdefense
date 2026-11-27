"""
ApexMart Configuration Settings
==============================
Server binding, database path, and CyberDefense SOC connection credentials loaded from .env / env.
"""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
ENV_PATH = BASE_DIR / ".env"

HOST = os.getenv("APEXMART_HOST", "0.0.0.0")
PORT = int(os.getenv("APEXMART_PORT", "5000"))
DB_PATH = BASE_DIR / "apexmart.db"


def load_env_file(env_path: Path = ENV_PATH, *, override: bool = False) -> dict[str, str]:
    """Read key=value pairs from .env without external dependencies."""
    parsed: dict[str, str] = {}
    if not env_path.exists():
        return parsed

    for raw in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        k = key.strip()
        v = val.strip().strip('"').strip("'")
        parsed[k] = v
        if override or k not in os.environ:
            os.environ[k] = v
    return parsed


def save_env_file(values: dict[str, str], env_path: Path = ENV_PATH) -> None:
    """Persist connection configuration to .env."""
    existing = load_env_file(env_path, override=False)
    existing.update({k: v for k, v in values.items() if v is not None})
    lines = [
        "# ApexMart Business Client Environment Variables",
        "# Do not commit this file with live secrets!",
        "",
    ]
    for k, v in existing.items():
        if v:
            lines.append(f"{k}={v}")
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def get_soc_connection_settings(*, reload_env: bool = False) -> tuple[str, str, str]:
    """Return (soc_url, business_id, business_secret) from env / .env."""
    if reload_env:
        load_env_file(ENV_PATH, override=False)
    soc_url = os.getenv("CYBERDEFENSE_SOC_URL", "http://127.0.0.1:8000").strip().rstrip("/")
    business_id = os.getenv("BUSINESS_ID", "").strip().lower()
    business_secret = os.getenv("BUSINESS_SECRET", "").strip()
    return soc_url, business_id, business_secret


load_env_file()
SOC_URL, BUSINESS_ID, BUSINESS_SECRET = get_soc_connection_settings()
