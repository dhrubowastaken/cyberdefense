# Black-Box Attack Scripts

Independent HTTP-only exploit scripts demonstrating external attacks against ApexMart (or any configured `--target` URL).

## Commands

```bash
uv sync                                                   # Install dependencies
uv run launch_killchain.py --target http://127.0.0.1:5000 # Interactive 4-stage killchain
uv run 1_recon_scan.py --target http://127.0.0.1:5000     # Stage 1: TCP scan + web enum (T1046)
uv run 2_brute_force.py --target http://127.0.0.1:5000    # Stage 2: Login brute force (T1110)
uv run 3_priv_esc.py --target http://127.0.0.1:5000       # Stage 3: Privilege escalation (T1068)
uv run 4_data_exfil.py --target http://127.0.0.1:5000     # Stage 4: Data exfiltration (T1041)
```

Add `--auto` to `uv run launch_killchain.py` to run all 4 stages continuously without pausing between steps.
