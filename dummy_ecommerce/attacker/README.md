# 🦹 Attacker CLI Toolpack & Live Demonstration Guide

This toolkit contains standalone Python scripts and curl commands to simulate real-world cyber attacks against the **ApexMart Storefront (`:5000`)**, monitored live by **CyberDefense SOAR-Lite (`:8000`)**.

---

## 🌐 Network Setup Options

### Option A: Running on a Single Machine (Demo / Dev)
- **ApexMart Target**: `http://localhost:5000`
- **CyberDefense SOC**: `http://localhost:8000`
- **Attacker Terminal**: Command Prompt / PowerShell in this directory.

### Option B: Running Across 2 or 3 Devices on the Same WiFi LAN
- **Device 1 (Target Server & SOC)**:
  - Find your WiFi IP: run `ipconfig` (Windows) or `ifconfig` (Mac/Linux), e.g. `192.168.1.50`.
  - Start SOC: `uv run python -m cyberdefense`
  - Start ApexMart: `uv run python dummy_ecommerce/run.py`
- **Device 2 (Attacker)**:
  - Connect to the same WiFi network.
  - Clone or copy this `dummy_ecommerce/attacker` folder.
  - Run attack scripts with `--target http://192.168.1.50:5000`.
- **Device 3 (SOC Analyst)**:
  - Open `http://192.168.1.50:8000` in browser to triage alerts and approve containment in real time!

---

## 🚀 Quickstart: Running Attacks

Prerequisites on the attacker machine:
```bash
pip install requests
```

### 1. Automated Full Killchain (All 4 Stages)
To run the guided multi-stage presentation:
```bash
python launch_killchain.py --target http://localhost:5000
```
Or run automatically without pauses:
```bash
python launch_killchain.py --target http://localhost:5000 --auto
```

---

### 2. Running Individual Attack Tools

#### Stage 1: Port Scan & Reconnaissance (MITRE T1046)
Probes 14 virtual network service ports and web discovery files:
```bash
python 1_recon_scan.py --target http://localhost:5000
```
*Expected Result:* CyberDefense SOC flags a **Medium/High Port Scan Alert** within 1 millisecond.

#### Stage 2: Credential Brute Force (MITRE T1110)
Fires rapid password dictionary guessing against the login portal:
```bash
python 2_brute_force.py --target http://localhost:5000 --user admin
```
*Expected Result:*
- CyberDefense SOC flags **High Severity Brute Force Alert**.
- If password cracks, escalates to **CRITICAL Account Compromise Alert**.
- If the SOC Admin clicks **[🚫 Block IP]**, the script immediately receives **HTTP 403 Forbidden: Quarantined by CyberDefense**.

#### Stage 3: Privilege Escalation (MITRE T1068)
Exploits unauthorized role parameter tampering to elevate a standard customer to Administrator:
```bash
python 3_priv_esc.py --target http://localhost:5000 --user john_doe
```
*Expected Result:* CyberDefense SOC flags **High/Critical Severity Privilege Escalation Alert**.

#### Stage 4: Mass Data Exfiltration (MITRE T1041)
Harvests sensitive customer financial records (credit cards, SSNs, addresses) from the confidential data room:
```bash
python 4_data_exfil.py --target http://localhost:5000
```
*Expected Result:*
- Exfiltrates 50 customer profiles and writes `exfiltrated_customers.json` locally.
- CyberDefense SOC flags **High/Critical Severity Data Exfiltration Alert (>105MB egress)**.

---

## 🖥️ In-Browser Attacker Meddling & Live Block Screen

The attacker can also attack or browse from their browser:
1. Open `http://<target-ip>:5000/login` in Google Chrome or Microsoft Edge.
2. Enter username `admin` and intentionally type 5 wrong passwords.
3. Switch to the CyberDefense SOC dashboard on `http://<target-ip>:8000`.
4. Click **[🚫 Block IP]** on the Brute Force alert card.
5. In the attacker's browser, submit the login form again or refresh `http://<target-ip>:5000`.
6. **Result:** The browser instantly displays the red **403 Access Denied: Quarantined by CyberDefense SOAR Perimeter Firewall** screen!

---

## ⌨️ Plain curl Cheat-Sheet (No Python Needed)

```bash
# Recon probe
curl -s http://localhost:5000/api/recon/probe-port/22
curl -s http://localhost:5000/.env

# Brute force login attempt
curl -s -X POST http://localhost:5000/api/auth/login -H "Content-Type: application/json" -d "{\"username\": \"admin\", \"password\": \"wrong123\"}"

# Privilege escalation
curl -s -X POST http://localhost:5000/api/user/role -H "Content-Type: application/json" -d "{\"username\": \"john_doe\", \"role\": \"admin\"}"

# Data exfiltration
curl -s http://localhost:5000/api/admin/customers/export -o stolen_records.json
```

