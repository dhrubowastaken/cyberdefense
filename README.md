# CyberDefense — Multi-Tenant Network SOC Platform

An autonomous **Multi-Agent AI Cyber Defense Assistant** protecting external network-connected business applications through **Detective**, **UEBA Behavior**, **Threat Intelligence**, **Responder (3-Tier Approval)**, and **Supervisor** agents, showcased against an independent vulnerable demo storefront (**ApexMart**) and standalone black-box exploit scripts.

---

## Repository Structure

```text
cyberdefense/
├── cyber_defense/          # Defender SOC Server (Network-hosted on 0.0.0.0:8000)
│   ├── src/cyberdefense/   # AuthStore (SQLite), TenantManager, Agents, LLM, FastAPI + WS
│   ├── dashboard/          # Admin Sign-In, Connected Clients Switcher, Scoped Admin Manager & SOC UI
│   ├── tests/              # Multi-tenant isolation, auth, temp-hold, auto-block, and detection tests
│   ├── run.py              # Direct SOC server launcher (`uv run run.py`)
│   ├── setup.py            # Direct interactive setup wizard (`uv run setup.py`)
│   └── generate_credentials.py # Exclusive CLI provisioning tool for Businesses, Admins & DB wipes
│
├── dummy_business/         # Protected Business Client (Independent ApexMart Storefront :5000)
│   ├── app/                # Vulnerable storefront + authenticated CyberDefenseSensor (Hold & Block middleware)
│   ├── .env.example        # Client SOC URL, BUSINESS_ID, and BUSINESS_SECRET template
│   ├── tests/              # Storefront, exploit & containment enforcement tests
│   └── run.py              # Direct client launcher + terminal setup prompt (`uv run run.py`)
│
└── attacks/                # Independent Black-Box Attacker Scripts (HTTP-only exploits)
    ├── 1_recon_scan.py     # Stage 1: TCP scan + web enumeration (T1046)
    ├── 2_brute_force.py    # Stage 2: Login discovery + brute force (T1110)
    ├── 3_priv_esc.py       # Stage 3: Cookie forgery + mass assignment (T1068)
    ├── 4_data_exfil.py     # Stage 4: Admin scrape + PII exfiltration (T1041)
    └── launch_killchain.py # Full 4-stage interactive killchain (`uv run launch_killchain.py`)
```

---

## Credential Provisioning (Zero Hardcoded Credentials)

Both `cyberdefense.db` and `apexmart.db` ship **without hardcoded demo passwords or secrets**.
Business IDs can only be created from the server CLI:

```bash
cd cyber_defense
uv run generate_credentials.py --admin <username> --business <business_id> --business-name "<Name>"
```

Once logged into the CyberDefense SOC dashboard, a Business Admin can create additional Admin logins scoped exclusively to their own Business under **Manage Business Admins**.

---

## Automated Defense Lifecycle (Temp Hold + 60s Auto-Block)

1. **Detection & Temp Hold**: When Detective flags a threat, CyberDefense immediately pushes `TEMP_HOLD` to the Business client so incoming requests from that source pause in-flight during AI investigation.
2. **LLM Triage**: Verified benign activity (`FALSE_POSITIVE`) auto-releases the hold cleanly; confirmed threats enter `SOFT_HOLD` (`HTTP 429`) with a live **60-second countdown** awaiting Admin response.
3. **60s Auto-Block Escalation**: If no SOC Admin approves or dismisses within 60 seconds, CyberDefense automatically enforces `BLOCK_IP` (`HTTP 403`) until manually unblocked by an Admin.

---

## Quick Start & Demonstration Flow

### Terminal 1 — Start CyberDefense SOC ([`cyber_defense/`](cyber_defense/README.md))
```bash
cd cyber_defense
uv sync
uv run generate_credentials.py   # If no admin/business has been provisioned yet
uv run run.py
```
Open the printed LAN URL (or `http://127.0.0.1:8000`) and sign in with your provisioned Admin credentials.

### Terminal 2 — Start ApexMart Business Client ([`dummy_business/`](dummy_business/README.md))
```bash
cd dummy_business
uv sync
uv run run.py
```
Enter your provisioned `BUSINESS_ID` and `BUSINESS_SECRET` when prompted (or save them in `.env`).

### Terminal 3 — Run Black-Box Attacks ([`attacks/`](attacks/README.md))
```bash
cd attacks
uv sync
uv run launch_killchain.py --target http://127.0.0.1:5000
```
Or run individual stages: `uv run 1_recon_scan.py`, `uv run 2_brute_force.py`, `uv run 3_priv_esc.py`, `uv run 4_data_exfil.py`.

---

## Running Automated Tests

```bash
cd cyber_defense && uv run pytest
cd ../dummy_business && uv run pytest
```
