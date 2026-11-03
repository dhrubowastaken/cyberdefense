# 🛡️ ApexMart & CyberDefense: Complete Live Demonstration Guide

This guide details how to demonstrate **CyberDefense SOAR-Lite** protecting the standalone **ApexMart E-Commerce Business** against live cyber attacks executed from an external command prompt or web browser over the same local WiFi network.

---

## 🎭 The 3-Entity Roleplay

| Role | Entity | Location | Access Level |
|---|---|---|---|
| **Entity 1: Victim Business** | **ApexMart Storefront** | Port `5000` (`http://0.0.0.0:5000`) | E-Commerce app with embedded CyberDefense Sensor & Containment Middleware |
| **Entity 2: Attacker** | **External Terminal / Browser** | External PC/Phone or Terminal on WiFi | Zero internal access. Attacks over HTTP/TCP network |
| **Entity 3: SOC Analyst** | **CyberDefense Platform** | Port `8000` (`http://localhost:8000`) | Tier 1 Detection (<1ms) + Tier 2 LLM Investigation + 1-Click Containment |

---

## 🚀 Step 1: Boot Up the Environment

### Terminal 1: Start CyberDefense SOC Platform
```bash
# In project root:
uv run python -m cyberdefense
```
- Open `http://localhost:8000` in your browser.
- Dark SOC Dashboard appears with live DEFCON status, event terminal, and empty alert feed.

### Terminal 2: Start ApexMart E-Commerce Business
```bash
# In a second terminal:
uv run python dummy_ecommerce/run.py
```
- The startup banner displays both your `localhost:5000` link and your **WiFi LAN IP** (e.g. `http://192.168.1.50:5000`).
- Open `http://localhost:5000` (or `http://<wifi-ip>:5000` on another device).
- Browse products, check the shopping cart, and view the roleplay guidance banners.

---

## 🦹 Step 2: Launching Live Attacks

Open **Terminal 3** (Attacker's command prompt).
Navigate to the attacker toolkit:
```bash
cd dummy_ecommerce/attacker
```

### Attack 1: Network & Endpoint Reconnaissance (MITRE T1046)
```bash
python 1_recon_scan.py --target http://localhost:5000
```
- **What the Attacker Sees:** The terminal scans 14 virtual TCP service ports and probes sensitive endpoints (`/.env`, `/config.json`, `/backup.sql`).
- **What the SOC Analyst Sees (Port 8000):**
  - Instant **Port Scan Alert (T1046)** (<1ms).
  - Lists probed ports and source IP.
  - Tier 2 LLM investigates and marks reconnaissance.

---

### Attack 2: Credential Brute Force (MITRE T1110)
```bash
python 2_brute_force.py --target http://localhost:5000 --user admin
```
- **What the Attacker Sees:** Rapidly tests passwords against `/api/auth/login`.
- **What the SOC Analyst Sees (Port 8000):**
  - **High/Critical Brute Force Alert (T1110)** flagged in real time.
  - LLM report explains: *"Repeated authentication failures detected followed by credential compromise"*.
- **The Containment Reaction:**
  1. On the SOC Dashboard (`:8000`), click **[🚫 Block IP]** on the Brute Force alert card.
  2. Notice the IP is instantly added to the Active Firewall Containment table.
  3. Notice the attacker terminal immediately outputs:
     `[🚫] ATTACK HALTED -- HTTP 403 FORBIDDEN: Our IP was QUARANTINED by CyberDefense!`

---

### Attack 3: In-Browser Attacker Meddling & 403 Quarantine Screen
- Even without command line tools, an attacker using a web browser can participate:
  1. Open `http://<server-ip>:5000/login` on any laptop or phone on the WiFi.
  2. Enter username `admin` and intentionally enter wrong passwords 5 times.
  3. The SOC Analyst sees the Brute Force alert and clicks **[🚫 Block IP]**.
  4. The user in the browser submits the login form again or refreshes the page.
  5. **BAM:** The browser immediately renders the **Quarantine Screen (HTTP 403)** with glowing red shield:
     `ACCESS QUARANTINED BY CYBERDEFENSE SOAR PERIMETER FIREWALL`.

---

### Attack 4: Privilege Escalation (MITRE T1068)
```bash
python 3_priv_esc.py --target http://localhost:5000 --user john_doe
```
- **Vulnerability:** Role parameter tampering on `/api/user/role`.
- **What Happens:** Standard user `john_doe` elevates to `admin`.
- **SOC Alert:** Tier 1 fires **Privilege Escalation Alert (T1068)**.
- **In-Browser alternative:** Visit `http://localhost:5000/profile` and click *"Execute Role Tampering"*!

---

### Attack 5: Mass Data Exfiltration (MITRE T1041)
```bash
python 4_data_exfil.py --target http://localhost:5000
```
- **Vulnerability:** Unrestricted customer PII export endpoint at `/api/admin/customers/export`.
- **What Happens:** Attacker dumps customer database (credit cards, SSNs, financial balances) into `exfiltrated_customers.json` (>105MB simulated egress).
- **SOC Alert:** Tier 1 flags **Mass Data Exfiltration Alert (T1041)** with critical severity.
- **In-Browser alternative:** Visit `http://localhost:5000/admin` and click *"Bulk Export Sensitive Customer PII"*.

---

### 1-Click Interactive Full Killchain
To present the complete multi-stage sequence in one command with pauses between stages:
```bash
python launch_killchain.py --target http://localhost:5000
```

---

## 🌟 Future Extension: UEBA Integration
The sensor middleware already records user identities, session tokens, request frequency, and IP associations into normalized telemetry. In the next phase, baseline behavioral models (abnormal login hours, impossible velocity, unusual query volumes) can be attached seamlessly.

