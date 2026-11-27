# ApexMart Demo Business Client

Standalone e-commerce storefront protected by CyberDefense via authenticated REST telemetry (`/api/telemetry/event`) and real-time WebSocket containment (`/ws/client`).

## Commands

```bash
uv sync         # Install dependencies
uv run run.py   # Prompt for missing .env credentials & launch on 0.0.0.0:5000
uv run pytest   # Run storefront, exploit, and containment tests
```

## Client Connection Config (`.env`)

Copy `.env.example` to `.env` or enter the values interactively when starting `uv run run.py`:

```env
CYBERDEFENSE_SOC_URL=http://127.0.0.1:8000
BUSINESS_ID=<your-business-id>
BUSINESS_SECRET=<your-generated-business-secret>
```

If CyberDefense is offline or credentials are missing, ApexMart prints `[NOT CONNECTED TO CYBERDEFENSE]` in the terminal and rescans every **5 seconds** in the background. When CyberDefense flags an attacking IP, ApexMart temporarily holds requests during AI evaluation (`TEMP_HOLD`), throttles (`HTTP 429`) during the 60s admin countdown (`SOFT_HOLD`), and hard-blocks (`HTTP 403`) once escalated or approved.
