#!/usr/bin/env python3
"""
Killchain Orchestrator (Runs Independent Attack Stages 1 -> 4)
================================================================
Paced runner so SOC Analysts can watch live detection, Temp Hold, LLM reasoning,
60-second Auto-Block escalation, and Perimeter containment unfold step by step.
"""

import argparse
import importlib.util
from pathlib import Path
import time

HERE = Path(__file__).resolve().parent


def _load(filename: str):
    spec = importlib.util.spec_from_file_location(filename[:-3], HERE / filename)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def main():
    parser = argparse.ArgumentParser(description="Run independent black-box attack stages against target URL")
    parser.add_argument("--target", default="http://127.0.0.1:5000", help="Target HTTP URL")
    parser.add_argument("--auto", action="store_true", help="Run all 4 stages continuously without pausing")
    args = parser.parse_args()

    s1 = _load("1_recon_scan.py")
    s2 = _load("2_brute_force.py")
    s3 = _load("3_priv_esc.py")
    s4 = _load("4_data_exfil.py")

    def pause_or_step(label: str):
        if args.auto:
            print(f"\n[*] Pausing 2.5s before {label}...")
            time.sleep(2.5)
            return
        input(f"\nPress ENTER to launch {label} (or Ctrl+C to stop)...")

    s1.run_recon(args.target)
    pause_or_step("Stage 2: Credential Brute Force")
    s2.run_brute_force(args.target)
    pause_or_step("Stage 3: Privilege Escalation")
    s3.run_priv_esc(args.target)
    pause_or_step("Stage 4: Mass PII Data Exfiltration")
    s4.run_exfil(args.target)


if __name__ == "__main__":
    main()
