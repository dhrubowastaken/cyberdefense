#!/usr/bin/env python3
"""
Attacker Killchain Orchestrator: Multi-Stage Cyber Attack Sequence
==================================================================
Simulates a complete 4-stage cyber killchain:
  Stage 1: Reconnaissance (Port Scan & Service Discovery - T1046)
  Stage 2: Credential Access (Brute Force Password Guessing - T1110)
  Stage 3: Privilege Escalation (Role Parameter Tampering - T1068)
  Stage 4: Exfiltration (Bulk Customer Financial Data Theft - T1041)

Designed for interactive live role-playing and presentation demos.
"""

import argparse
import subprocess
import sys
import time
from pathlib import Path

ATTACKER_DIR = Path(__file__).resolve().parent


def run_stage(script_name: str, target: str, prompt_user: bool = True) -> bool:
    script_path = ATTACKER_DIR / script_name
    cmd = [sys.executable, str(script_path), "--target", target]

    if prompt_user:
        try:
            input(f"\n👉 Press [ENTER] to execute {script_name} against {target} (or Ctrl+C to abort)... ")
        except (KeyboardInterrupt, EOFError):
            print("\nAborted.")
            sys.exit(0)

    print(f"\n[>>>] Running {script_name}...")
    res = subprocess.run(cmd)
    return res.returncode == 0


def main():
    parser = argparse.ArgumentParser(description="Multi-Stage Cyber Killchain Demo")
    parser.add_argument("--target", default="http://localhost:5000", help="Target ApexMart URL (e.g. http://192.168.1.50:5000)")
    parser.add_argument("--auto", action="store_true", help="Run all stages automatically without pausing for input")
    args = parser.parse_args()

    target = args.target.rstrip("/")

    print("\n" + "█" * 70)
    print(" ☠️  FULL CYBER KILLCHAIN ATTACK DEMONSTRATION")
    print(f" Target Application:  {target}")
    print(" Connected Network:   Local WiFi / Host Enclave")
    print(" Defense Monitoring:  CyberDefense Agentic SOAR-Lite")
    print("█" * 70)
    print("""
 Stages To Be Executed:
   [1] 1_recon_scan.py   -> Reconnaissance & Discovery (MITRE T1046)
   [2] 2_brute_force.py  -> Credential Brute Force      (MITRE T1110)
   [3] 3_priv_esc.py     -> Privilege Escalation        (MITRE T1068)
   [4] 4_data_exfil.py   -> Mass Data Exfiltration      (MITRE T1041)
""")

    # Stage 1
    run_stage("1_recon_scan.py", target, prompt_user=not args.auto)
    if args.auto:
        time.sleep(2)

    # Stage 2
    run_stage("2_brute_force.py", target, prompt_user=not args.auto)
    if args.auto:
        time.sleep(2)

    # Stage 3
    run_stage("3_priv_esc.py", target, prompt_user=not args.auto)
    if args.auto:
        time.sleep(2)

    # Stage 4
    run_stage("4_data_exfil.py", target, prompt_user=not args.auto)

    print("\n" + "█" * 70)
    print(" [🏁] KILLCHAIN SEQUENCE COMPLETE!")
    print(" Check the CyberDefense SOC Dashboard at http://localhost:8000:")
    print("  • Notice the Tier 2 LLM cross-correlating all 4 stages into a single attacker profile!")
    print("  • Observe DEFCON rating elevation to DEFCON 1!")
    print("  • Click [Block IP] on any alert to test live containment.")
    print("█" * 70 + "\n")


if __name__ == "__main__":
    main()

