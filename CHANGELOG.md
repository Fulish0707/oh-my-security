# Changelog

All notable milestones for **AEGIS — Air-Gapped Autonomous Local AI Safeguard (Mini-SOC)**.

## [2.0.0] — Commercial v2.0 Release (Phase 41)

### Added
- **Per-Route Rate Limiting (`guard-proxy`, `blue-core`, Console v2):**
  - Optional `rate_limit_rpm` (`1..10000`) and `rate_limit_burst` on route policies (`soc:route_policies`).
  - `FailOpenRouteRateLimiter` backed by Redis fixed-window counters (`soc:rl:<prefix>:<ip>`, 60s TTL) with bounded local fallback and `0.15s` fail-open timeout.
  - Returns opaque `HTTP 429 {"detail":"Rate limit exceeded"}` with `Retry-After` header and ships 429 events to `soc:logs` while exempting internal/allowlisted IPs and `/guard/health`.
- **Custom Header / User-Agent / Method / Path Rule Engine:**
  - `FailOpenCustomRuleStore` (`soc:custom_rules`, 2s cache) using strictly linear O(N) string matching (`contains` / `exact` / `prefix`, zero regex / zero ReDoS) with `allow`, `block` (403), and `decoy` actions.
  - Enforced cleanly after `Allowlist` and `Route bypass`, before `Blocklist 403`, `Rate Limit 429`, `Tarpit`, `Decoy`, and `Canary`.
  - Managed via `GET/POST /api/rules`, `DELETE /api/rules/{id}` (viewer read-only RBAC enforced), and the new **Custom Rules** sub-tab in **Access Control**.
- **Enhanced Access Simulator & v2.0 Config Backup:**
  - `POST /api/access/simulate` now accepts optional `method`, `user_agent`, and `headers`, evaluating custom rules (`CUSTOM_RULE_ALLOW`, `CUSTOM_RULE_BLOCK_403`, `CUSTOM_RULE_DECOY`) and reporting matched `rate_limit_rpm`.
  - `GET /api/config/export` upgraded to schema `"2.0"` including `custom_rules` and per-route `rate_limit_rpm`, while `POST /api/config/import` remains 100% backward-compatible with `"1.4"` snapshots.
- **First-Run Hardening Checklist & Operator Packaging:**
  - Interactive, collapsible/dismissible **Hardening checklist** (`X / 4 complete`) on **Overview** with one-click deep links to password rotation, 4-point self-test, autopilot verification, and policy/webhook setup.
  - Added `CHANGELOG.md` and `docs/OPERATOR_QUICKSTART.md`.

## [1.9.0] — CI/CD & Headless-Browser E2E Gate (Phases 39–40)

### Added
- Dockerized Playwright Chromium E2E test suite (`--profile e2e`) verifying strict air-gap (zero external requests), security headers, login, live WebSocket updates, EventDrawer, Logs/Audit Ledger, Access Control simulator + CIDR cleanup, scoped API tokens, 2-step global sign-out, and viewer RBAC.
- GitHub Actions CI pipeline (`.github/workflows/ci.yml`) running full unit/integration tests, production Compose validation, and full-stack headless-browser E2E on every push/PR.

## [1.8.0] — Scoped API Tokens & Global Session Revocation (Phase 38)

### Added
- Named, scoped (`admin` / `viewer`) API keys (`aegis_ak_<id>_<secret>`) with optional expiry, SHA-256 hashing, last-used tracking, and instant revocation.
- Per-session `jti` revocation on logout and global session epoch revocation (`POST /api/auth/revoke-all`) with 2-step confirmation in Console v2.

## [1.7.0] — Production TLS, Air-Gap Bundles & Deep Security Hardening (Phases 35–37)

### Added
- Production TLS reverse-proxy bundle (`docker-compose.prod.yml`, `deploy/Caddyfile`, `.env.example`) and offline air-gap bundle scripts (`scripts/airgap_bundle.sh`, `scripts/airgap_bundle.ps1`).
- Hardened Nginx headers (CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`), ReDoS-safe regexes, SSRF-pinned webhook client, Redis ACL password support, and IPv4-mapped IPv6 canonicalization.

## [1.6.0] — AEGIS Console v2 Redesign (Phase 33–34)

### Added
- Universal minimalist security console (`#09090b` / `#111114`), 4-page navigation (`Overview`, `Logs`, `Access Control`, `Settings & Reports`), slide-over `EventDrawer` with plain-English Decision Advisor, CIDR blocklist/allowlist, Access Simulator, and Config Backup/Restore (`v1.4`).

## [1.5.0] — Commercial Operations & Active Defense (Phases 25–32)

### Added
- Drop-in `guard-proxy` reverse proxy with fail-open Redis Streams log shipping, dynamic blocklist/allowlist, adaptive tarpit, synthetic honey-token `DECEIVE` shadow-sandbox (`@example.invalid`), and custom canary traps.
- Cookie-based `HttpOnly` operator auth, `viewer` read-only RBAC, 4-point defense self-test, security posture grade (`A+`–`F`), password rotation, and scheduled webhook digests.

## [1.0.0] — 3-Tier Air-Gapped Autonomous Mini-SOC Core (Phases 1–24)

### Added
- Tier 1 deterministic regex/entropy/behavioral filter + semantic prompt injection guardrail (ONNX/FastEmbed).
- Tier 2 read-only Qdrant MITRE ATT&CK RAG + Tier 3 local 8B SLM (`llama-server`) structured verdict engine.
- Anti-Self-DoS `PolicyValidator`, auto-containment circuit breaker, SQLite incident ledger, and autopilot modes (`observe`, `guarded_auto`, `strict_auto`).
