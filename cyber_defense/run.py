#!/usr/bin/env python3
"""
CyberDefense Direct Launcher
============================
Run directly with: uv run run.py
"""

import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from cyberdefense.__main__ import main


if __name__ == "__main__":
    main()
