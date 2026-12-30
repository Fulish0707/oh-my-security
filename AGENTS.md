# AEGIS Workspace Guidelines

Project rules for **AEGIS — Air-Gapped Autonomous Local AI Safeguard (Mini-SOC)**.

## Runtime & Tooling (Docker-First)
- Run **all** backend tests (`pytest`), frontend builds (`tsc && vite build`), and benchmarks inside Docker. Do not ask the user to install host Python or Node.js.
- On Windows PowerShell 5.1, use `;` (not `&&` or `||`) and check `$LASTEXITCODE`. Run `docker compose` commands with `BypassSandbox: true`.
- Preserve host port separation:
  - `llama-server`: `127.0.0.1:8080:8080`
  - `guard-proxy`: `${GUARD_PROXY_PORT:-8088}:8080` (do **not** bind host `8080`)
  - `soc-dashboard`: `0.0.0.0:3000:80`
  - `blue-core-api`: `127.0.0.1:8001:8001`
  - `target-api`: `0.0.0.0:8000:8000`
- Keep `guard-proxy/guard_app.py` named `guard_app.py` (not `main.py`) to avoid colliding with `target-api/main.py` on shared `PYTHONPATH`.

## Security, Legal & Reliability Invariants
- **100% Air-Gapped UI:** Never add external CDN links, remote fonts, scripts, or telemetry to `soc-dashboard/`.
- **Out-of-Band & Fail-Open:** Any Redis/SLM/webhook lookup in `guard-proxy/`, `target-api/`, or `blue-core/` must use bounded timeouts and fail open so upstream traffic stays available.
- **Legal Active Defense Only:** Restrict responses to `Tarpit`, `DECEIVE` synthetic honey-token sandbox (`@example.invalid`), and `403` blocklist rules. Never implement offensive hack-back.
- **Anti-Self-DoS:** Never block or trap whitelisted/internal IPs or CIDR ranges overlapping `WHITELIST_CIDRS`. Always canonicalize IPv4-mapped IPv6 (`::ffff:...`) and CIDR targets.
- **Backward Compatibility & Auth:** Keep `X-API-Key` support for CLI/tests alongside the `HttpOnly` `aegis_session` cookie. Never inject `X-API-Key` automatically in `soc-dashboard/nginx.conf.template`. Enforce read-only `viewer` RBAC (`HTTP 403` on mutations + disabled UI controls).
- **Safe Defaults for Unit Tests:** Keep optional guards backward-compatible when omitted in legacy tests (e.g., `AutoContainmentGuard(..., enable_deception=False)` while `worker.py` passes `settings.enable_deception`).

## Frontend UI Standard (AEGIS Console v2)
- Use a **universal, minimalist security console** aesthetic: neutral `#09090b` canvas, `#111114` surfaces, `1px solid #27272a` borders, restrained semantic accents (emerald/rose/amber/violet), and `font-mono tabular-nums` for IPs, scores, MITRE IDs, and TTLs.
- Avoid gimmicky neon/glow/radar/space-theme clutter unless explicitly requested.
- Keep state, WebSocket streaming, RBAC (`isReadOnly`), and API mutations separated in `soc-dashboard/src/hooks/useAegis.ts`, with thin page components (`OverviewPage`, `LogsPage`, `AccessControlPage`, `SettingsReportsPage`) and slide-over `EventDrawer`.
- Enforce non-expert clarity: plain-English Decision Advisor verdicts, Harm badges (`PROBE` / `LIKELY_HARM` / `CONFIRMED_HARM`), 2-step confirmation before allowlisting `SAFE_TO_BLOCK` alerts, and collapsible `<details>` for raw technical forensics.

## Verification Standard
- Never claim tests, builds, or live endpoints pass without running them and inspecting the output.
- After phase changes, sync `PROGRESS.md` (and `README.md` when counts or major features change).
