---
name: aegis-dev-workflow
description: >-
  Run AEGIS Docker tests, selectively rebuild and restart Compose services,
  validate production TLS config, probe live REST/dashboard endpoints on
  Windows PowerShell 5.1, and sync project docs. Use after editing blue-core,
  guard-proxy, target-api, or soc-dashboard.
---

# AEGIS Dev & Verification Workflow

Run all commands from `c:\Users\user\Documents\Python\oh-my-security` using Windows PowerShell 5.1 (`;` instead of `&&`/`||`).

## 1. Run Full Docker Test Suite
Always rebuild `test-runner` after editing Python code or tests:
```powershell
docker compose --profile test run --rm --build test-runner
```
Confirm all tests pass (`0` failures) before restarting live services.

## 2. Rebuild & Restart Changed Services
Rebuild only the affected services (keeping `redis`, `qdrant`, and `llama-server` running):
```powershell
docker compose --profile llm up -d --build guard-proxy blue-core blue-core-api soc-dashboard
```
For frontend-only edits:
```powershell
docker compose --profile llm up -d --build soc-dashboard
```
Verify `tsc && vite build` finishes cleanly with zero errors.

## 3. Validate Production Compose Bundle
Whenever `docker-compose.prod.yml` or `deploy/Caddyfile` changes:
```powershell
docker compose -f docker-compose.prod.yml config -q
```

## 4. Probe Live Endpoints
Check dashboard HTML, stack health, self-test, and access simulator:
```powershell
$html = Invoke-WebRequest -Uri http://localhost:3000/ -UseBasicParsing
"INDEX_STATUS=$($html.StatusCode)"
Invoke-RestMethod -Uri http://localhost:3000/api/health/stack | ConvertTo-Json -Depth 4
Invoke-RestMethod -Uri http://127.0.0.1:8001/api/access/simulate -Method Post -ContentType "application/json" -Body '{"client_ip":"127.0.0.1","path":"/api/v1/customers"}' | ConvertTo-Json -Depth 4
```
For `POST /api/diagnostics/self-test` (requires admin auth):
```powershell
Invoke-RestMethod -Uri http://127.0.0.1:8001/api/diagnostics/self-test -Method Post -Headers @{ "X-API-Key" = "mini-soc-dev-key" } | ConvertTo-Json -Depth 4
```
Confirm `components` (`redis`, `qdrant`, `llama_server`, `guard_proxy`) are `true`, `dlq_count` is `0`, and `posture_score` / `posture_grade` match expectations.

## 5. Sync Documentation
- Append a concise phase entry (files, key changes, exact verified test count and probe output) to `PROGRESS.md`.
- Update test counts and headline feature summary in `README.md` when milestones change.
