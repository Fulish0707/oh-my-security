# AEGIS v2.0 Operator Quickstart

Deploy **AEGIS (Air-Gapped Autonomous Local AI Safeguard)** in front of any HTTP API in under 5 minutes.

---

## 1. Quick Start (Local / Evaluation)

```powershell
# 1. Start the full stack (with local 8B GPU SLM)
docker compose --profile llm up -d --build

# 2. Verify all services are healthy
Invoke-RestMethod http://localhost:3000/api/health/stack | ConvertTo-Json -Depth 4
```

- **AEGIS Console v2:** `http://localhost:3000` (default dev credentials: `admin` / `aegis-admin`)
- **Guard Proxy (drop-in HTTP reverse proxy):** `http://localhost:8088` → forwards to `UPSTREAM_URL` (default `http://target-api:8000`)
- **Blue Core API (localhost only):** `http://127.0.0.1:8001`

---

## 2. Production Deployment (TLS + Hardened Secrets)

1. Copy `.env.example` to `.env.prod` and generate strong secrets:
   - `SOC_API_KEY`, `SESSION_SECRET`, `REDIS_PASSWORD`
   - `ADMIN_PASSWORD` (or bcrypt `ADMIN_PASSWORD_HASH`)
   - `UPSTREAM_URL` (your protected backend, e.g., `http://your-app:8000`)
   - `WHITELIST_CIDRS` (your internal/admin/monitoring subnets — never blocked)
   - `TRUSTED_PROXY_CIDRS` (exact CIDRs of your edge load balancer / Caddy)
   - `AEGIS_DOMAIN` (FQDN for automatic HTTPS in `deploy/Caddyfile`)
2. Validate and launch:
   ```powershell
   docker compose -f docker-compose.prod.yml --env-file .env.prod config -q
   docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --build
   ```

---

## 3. Air-Gapped Transfer (Zero-Internet Environments)

On a connected staging machine:
```bash
# Linux / macOS
bash scripts/airgap_bundle.sh export ./aegis-airgap-bundle

# Windows PowerShell 5.1
.\scripts\airgap_bundle.ps1 -Action export -BundleDir .\aegis-airgap-bundle
```
Copy `./aegis-airgap-bundle` (Docker images + Compose/Caddy manifests + optional local GGUF weights + `SHA256SUMS.txt`) via approved media to the air-gapped host, then run:
```bash
# Linux / macOS
bash scripts/airgap_bundle.sh load ./aegis-airgap-bundle

# Windows PowerShell 5.1
.\scripts\airgap_bundle.ps1 -Action load -BundleDir .\aegis-airgap-bundle
```
AEGIS Console v2 serves 100% of assets locally with strict CSP (`default-src 'self'`) and zero external CDNs or telemetry.

---

## 4. First-Run Hardening Checklist

Sign in to **Overview** and complete the built-in **Hardening checklist** (`4 / 4 complete`):

1. **Rotate default admin password:** Open **Settings & Reports → Operator security** and rotate `admin` password (automatically revokes all prior sessions).
2. **Run 4-point defense self-test:** Click **Run now** on Overview to verify SQLi detection, prompt-injection detection, anti-Self-DoS whitelist protection, and canary traps (`4/4 passed`, zero side effects on live blocklists).
3. **Verify autonomous protection:** Confirm Autopilot is in **Guarded** (recommended) or **Strict** mode rather than **Observe**.
4. **Configure access policy or webhook:**
   - **Access Control → Route Policies:** Set per-route modes (`bypass` / `observe` / `standard` / `strict`) and optional **Rate limit (req/min)** (`HTTP 429` + `Retry-After` on breach, fail-open).
   - **Access Control → Custom Rules:** Add ordered linear-time `allow` / `block` / `decoy` rules matching `User-Agent`, `Header`, `Method`, or `Path`.
   - **Access Control → Test access:** Dry-run any `(IP, method, path, User-Agent)` tuple before rolling out rules.
   - **Settings & Reports → Runtime & Alerts:** Configure a Slack/Teams/generic webhook URL and click **Send test**.

---

## 5. RBAC, Scoped API Tokens & Config Backup

- **Read-only Viewer accounts:** Configure `VIEWER_USERNAME` + `VIEWER_PASSWORD_HASH` (or create a scoped `viewer` API token in **Settings & Reports → API tokens**). Viewers get `HTTP 200` on read endpoints and `HTTP 403` on all mutations.
- **Scoped API tokens (`aegis_ak_...`):** Use `viewer` tokens for SIEM/metrics scraping (`X-API-Key: aegis_ak_...`) and revoke compromised tokens individually without rotating the master key.
- **Global Session Sign-Out:** Use **Settings & Reports → Operator security → Sign out all sessions** to immediately invalidate every active browser cookie.
- **Config Backup / Restore (v2.0):** Export JSON snapshots (`policies` with `rate_limit_rpm`, `custom_rules`, `custom_canaries`, `allowlist`, manual `blocklist`, runtime settings — secrets excluded) and restore them safely across environments. Backups from v1.4 remain 100% compatible.

---

## 6. Troubleshooting

| Symptom | Check / Resolution |
| --- | --- |
| `8B GPU SLM` shows `DOWN` | Confirm `--profile llm` is enabled and `llama-server` container has NVIDIA GPU access (`docker logs llama-server`). Tier 1 + Tier 2 continue operating fail-open even if SLM is down. |
| Legitimate client gets `429` or `403` | Use **Access Control → Test access** with the client's IP, method, path, and User-Agent to see the exact matched rule, then add an allowlist entry or `allow` custom rule. |
| `dlq_count > 0` on Overview | Inspect `docker logs blue-core` for malformed upstream payloads, then clear via **Settings & Reports → Clear DLQ**. |
| Session suddenly signed out | Password rotation or **Sign out all sessions** bumps the session epoch; sign in again with the updated password. |
