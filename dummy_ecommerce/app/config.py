"""
ApexMart Configuration Settings
==============================
Holds server options, security flags, and CyberDefense SOC integration settings.
Can be overridden via environment variables for easy multi-PC LAN setups.
"""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# Server Binding
HOST = os.getenv("APEXMART_HOST", "0.0.0.0")
PORT = int(os.getenv("APEXMART_PORT", "5000"))

# CyberDefense SOC Server URL (Change if SOC is on another PC, e.g. http://192.168.1.100:8000)
SOC_URL = os.getenv("CYBERDEFENSE_SOC_URL", "http://127.0.0.1:8000").rstrip("/")

# Database
DB_PATH = BASE_DIR / "apexmart.db"

# Session / JWT Secret (Intentionally simple for demo)
SECRET_KEY = os.getenv("APEXMART_SECRET", "super-secret-apexmart-key-2026")

# Intentional Vulnerability Toggles (All enabled for live attack demonstration)
VULNERABILITIES = {
    "brute_force_no_ratelimit": True,
    "role_tampering_allowed": True,
    "unauthenticated_exfiltration": True,
    "probe_endpoints_exposed": True,
}

