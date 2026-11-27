# CyberDefense SOC Server

Network-hosted multi-tenant Security Operations Center powering Detective, Behavior (UEBA), Threat Intelligence, Responder (3-Tier Approval), and Supervisor agents.

## Commands

```bash
uv sync                        # Install dependencies
uv run run.py                  # Start the SOC server on 0.0.0.0:8000
uv run setup.py                # Interactive LLM / threshold setup wizard
uv run generate_credentials.py # Provision Business IDs, generate/rotate strong Admin credentials, or wipe DB
uv run pytest                  # Run unit and multi-tenant isolation tests
```

## Configuration & Provisioning

- Server settings, temp hold / 60s auto-block timeouts, and detection thresholds live in `config.yaml`.
- LLM API keys (`GEMINI_API_KEY` or `OLLAMA_BASE_URL`) belong in `.env` (see `.env.example`).
- `cyberdefense.db` starts **empty with zero hardcoded demo credentials**.
- New **Business IDs & secrets** can only be provisioned from the CLI via `uv run generate_credentials.py`.
- Authenticated Business Admins can create additional Admin logins scoped strictly to their own authorized Business inside the dashboard.
