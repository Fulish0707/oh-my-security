# Progress Log — oh-my-security

Current version: **`v2.5.0`** (Phases 1–50) · **196/196** unit/integration tests · **6/6** Playwright browser E2E tests · Live GPU benchmark: **100%** recall, **0.00%** FPR, **0.244 ms** benign mean, **1,967.7 ms** escalated GPU mean, `0` DLQ.

For setup and deployment, see [README.md](README.md) and [docs/OPERATOR_QUICKSTART.md](docs/OPERATOR_QUICKSTART.md).

---

## Release History

### v2.5.0 — 5-Cycle Adversarial Security Audit & Hardening *(Phases 46–50)*
- Completed 5 consecutive source-level reverse-engineering & hardening cycles covering 22 findings across `guard-proxy`, `blue-core`, `url_safety`, `feature_extractor`, `containment`, `ledger`, `api`, and `soc-dashboard` Nginx.
- Key closures: default `TRUSTED_PROXY_CIDRS=""`, `4 KB` head+tail body preview, malicious-only `SLMVerdictCache`, parallel IP+actor windows, per-username login lockout, `Sec-Fetch-Site`/Referer CSRF, case-insensitive + double-encoded/`;` path smuggling defense, route-override header stripping, NAT64/6to4/Teredo/userinfo SSRF defense, `nosql_injection` + expanded SSRF/CMDi/XSS rules, deferred body streaming + `Content-Length` validation, PBKDF2 length cap + `no-store` headers, bounded recidivism LRU, WebSocket cap (`32`), whitespace CSV escaping, IPv6-mapped tarpit canonicalization, and Nginx `server_tokens off` + `Permissions-Policy`.
- Verified: **`196/196`** Python tests (20 new regression tests in `test_phase46..50`) · **`6/6`** Playwright E2E (`9.83s`) · live Nginx headers verified.

### v2.4.0 — Speed & Accuracy Engine Upgrade *(Phase 45)*
- Added generic endpoint template normalization and route classifiers (`normalize_endpoint_template`, `is_pii_endpoint`, `extract_resource_id`, `is_auth_endpoint`) in `blue-core/tier1_filter.py` so detection works on arbitrary REST apps.
- Decoupled Tier 1 ingestion from Tier 3 GPU processing via `asyncio.PriorityQueue` (2 background workers) and added bounded TTL/LRU `SLMVerdictCache` (never caches PI or tokenless behavioral events; rewrites `proposed_rule` per attacker IP).
- Offloaded `guard-proxy` rule-hit and tarpit outcome Redis writes to `AsyncTelemetryDispatcher` off the hot path with graceful shutdown drain.
- Verified: **`176/176`** Python tests · **`6/6`** Playwright E2E (`9.70s`, 4/4 services `UP`).

### v2.3.0 — Open-Source Readiness Pack *(Phase 44)*
- Added official Apache-2.0 `LICENSE`, `SECURITY.md` (Threat Model & Kerckhoffs's Principle hardening), and `CONTRIBUTING.md`.
- Added fail-open external detection pack loader (`blue-core/pack_loader.py`, `RULE_PACKS_DIR`) with non-clobbering Redis seeding and Qdrant `extra_docs` support, plus `deploy/packs/example-pack.json` and `deploy/docker-compose.standalone.yml` (CPU-first, optional `--profile llm`).
- Added `PATCH` to `CORSMiddleware` `allow_methods`. Added `LICENSE`/`SECURITY.md`/`CONTRIBUTING.md` to `tests/Dockerfile.test`.

### v2.2.0 — Custom Rule Lifecycle, Hit Telemetry & Reordering *(Phase 43)*
- Added `PATCH /api/rules/{id}`, `POST /api/rules/reorder`, `POST /api/rules/{id}/reset-hits`, race-free `soc:custom_rules:hits` counter in `guard-proxy`, `ohmysec_custom_rule_hits_total` Prometheus metric, and Console v2 Priority / Status toggle / Hits / Move Up-Down controls.
- Verified live: `POST` rule → `guard-proxy` hit (`HITS=1`) → `PATCH enabled=false` → `/metrics` contains `ohmysec_custom_rule_hits_total` → `DELETE` cleanup.

### v2.1.0 — Observability & SIEM Export Pack *(Phase 42)*
- Added stdlib Prometheus `GET /metrics` (auth-gated, `viewer`-token friendly) exporting stream counts, noise cut ratio, active blocks/decoys/rules, circuit breaker, consumer-group lag (`XPENDING`), posture score, component health, ledger action counters, and SLM latency/warmup fallbacks.
- Added fail-open CEF/JSONL SIEM sink (`blue-core/siem.py`) with SSRF-guarded/IP-pinned HTTP forwarding, 5s settings hot-reload, local rotating file sink (`SIEM_FILE_PATH`), `POST /api/settings/siem/test`, and UI controls in **Settings & Reports**.
- Added `deploy/grafana-dashboard.json` (Grafana dashboard template for `ohmysec_*` metrics) and extended `/api/health/stack` with `consumer_pending` and `slm_last_latency_ms`.
- Verified: **`165/165`** tests · live `/metrics` (`401` unauth / `200` auth).

### v2.0.1 — Branding & Docs Consistency Pass
- Aligned `CHANGELOG.md`, `docs/OPERATOR_QUICKSTART.md`, and Console UI copy (`index.html`, `LoginScreen.tsx`, `App.tsx`) to `oh-my-security` while preserving all backward-compatible internal identifiers (`aegis_session`, `aegis_ak_*`, `aegis-admin`, `AEGIS_DOMAIN`, container UID/tags).
- Verified: **`161/161`** tests · **`6/6`** E2E (with title & heading assertions) · `GET http://localhost:3000/` `200 OK` (`<title>oh-my-security — Security Console</title>`).

### v2.0.0 — Rate Limits, Custom Rules & Release Packaging *(Phase 41)*
- Added fail-open per-route rate limiting in `guard-proxy` (`429` + `Retry-After`) using an atomic Redis Lua script with self-healing TTL.
- Added linear `O(N)` custom rules (`allow` / `block` / `decoy`) on `User-Agent`, headers (`multi_items()` safe), method, and path — zero regex, zero ReDoS.
- Extended the **Test access** simulator and config backup/restore (`v2.0`, backward-compatible with `v1.4`).
- Added the **Hardening checklist** to **Overview**, plus [CHANGELOG.md](CHANGELOG.md) and [docs/OPERATOR_QUICKSTART.md](docs/OPERATOR_QUICKSTART.md).
- Verified: **`161/161`** tests · **`6/6`** E2E · live Lua `200,200,429(Retry-After=60)` probe.

### v1.9.0 — Air-Gap Ops Kit & CI Browser E2E *(Phases 39–40)*
- Decoupled `REDIS_PASSWORD` from `REDIS_URL` across all services so passwords with arbitrary special characters work without URL encoding.
- Added cross-platform offline bundle scripts (`scripts/airgap_bundle.sh` and `.ps1`) with LF/CRLF `SHA256SUMS.txt` verification and tamper/traversal checks.
- Added Dockerized Playwright Chromium E2E suite (`--profile e2e`) covering air-gap network enforcement, login, live WebSockets, drawer, simulator, tokens, and `viewer` RBAC — and wired it into `.github/workflows/ci.yml`.
- Verified: **`153/153`** tests · **`6/6`** E2E · special-char prod Redis smoke boot OK.

### v1.8.0 — Scoped API Tokens & Session Revocation *(Phase 38)*
- Added named `admin` / `viewer` API tokens (SHA-256 hashed in Redis, one-time reveal, instant revocation, separate `last_used` hash to avoid resurrection races).
- Added Redis-backed `jti` & `session_epoch` revocation across logout, password rotation, and 2-step **Sign out all sessions**, closing active WebSockets mid-stream (`1008`).
- Verified: **`146/146`** tests · **`7/7`** live WS-over-Nginx smoke checks.

### v1.7.0 — Hardening Audit, ReDoS Fixes & Non-Root Containers *(Phases 35–37)*
- Closed all 15 findings from the internal security audit: auth on all read APIs + WS `Origin` check, path smuggling rejection, SSRF validator, XFF/CIDR/IPv6 floors, `SameSite=Strict` + CSRF `Origin`, CSV formula escaping, and strict CSP headers.
- Fixed 3 `O(N²)` ReDoS regexes (`mark_as_benign`, `_COMMENT_RE`, `xss_script_payload`), bounded NFKD/decode loops, hardened `<DATA_hex>` prompt isolation, and added `PinnedWebhookTransport` (RFC 6066 SNI, DNS-rebinding defense).
- Hardened containers (`uid=10001`, `no-new-privileges`, prod Redis `--requirepass`), moved `PUT /api/settings` DNS check to async, and ran the post-Phase-36 live GPU benchmark (**`1,967.7 ms`** mean, down `-13.8%`).
- Verified: **`139/139`** tests · real local TLS SNI handshake · **`100%`** live GPU recall.

### v1.6.0 — Minimalist Console v2 & CIDR Tools *(Phases 33–34)*
- Rebuilt `soc-dashboard` from the ground up into a neutral zinc 4-page console (**Overview**, **Logs**, **Access Control**, **Settings & Reports**) with a slide-over drawer and headless `useAegis.ts` hook (CSS `-39%`, JS `-12%`).
- Added CIDR/subnet blocklist & allowlist support, `POST /api/access/simulate`, and `v1.4` config export/import.
- Verified: **`103/103`** tests.

### v1.5.0 — Commercial Operations & Active Defense *(Phases 25–32)*
- Built the drop-in `guard-proxy` sidecar (`:8088`), optional deduplicated webhooks, dynamic allowlist, plain-English Decision Advisor, outcome-aware harm badges, and synthetic honey-token `DECEIVE` sandbox (`@example.invalid`).
- Added PBKDF2 `HttpOnly` auth, `viewer` RBAC, operator audit attribution, 5s settings hot-reload, Caddy TLS bundle, 4-point self-test, custom canary traps, blast-radius rollback, in-app password rotation, scheduled digests, and posture grade (`A+`–`D`).
- Verified: **`100/100`** tests.

### v1.0.0 — Core 3-Tier Pipeline & Adversarial Hardening *(Phases 1–24)*
- Built the fail-open Redis Streams pipeline, read-only Qdrant RAG (`16` static docs), local `Foundation-Sec-8B-Instruct` JSON verdict client, `PolicyValidator`, OWASP Web/API Top 10 + BOLA/IDOR rules, adaptive tarpit, circuit breaker, SQLite WAL ledger, and autopilot modes.
- Verified across 100-round gauntlet (**`100/100`**), Red-Team audit (**`0/6`** vulnerable), Breaker R1–R4 (**`14/14`**, **`10/10`**, **`7/7`**, **`8/8`**), and live closed-loop containment (`3.53s` time-to-contain).

---

<details>
<summary><strong>Live GPU Latency Trend (660 events · RTX 4070 Ti 12 GB)</strong></summary>

<br>

| Milestone | Benign Mean / p95 | Escalated GPU Mean / p95 | Recall / ASR / FPR |
| :--- | :---: | :---: | :---: |
| Phase 9 (Initial GPU run) | `1.507 ms / 6.291 ms` | `3,357 ms / 4,139 ms` | `100% / 0% / 0.00%` |
| Phase 14 (Prompt & token tuning) | `1.566 ms / 6.883 ms` | `2,518 ms / 2,706 ms` | `100% / 0% / 0.00%` |
| Phase 20 (LRU cache + compact prompt) | `0.283 ms / 0.375 ms` | `2,282 ms / 2,444 ms` | `100% / 0% / 0.00%` |
| Phase 37 (ReDoS fixes + flash-attn) | **`0.244 ms / 0.320 ms`** | **`1,967.7 ms / 2,148.4 ms`** | **`100% / 0% / 0.00%`** |

</details>

<details>
<summary><strong>Full Phase Index (Phases 1–41)</strong></summary>

<br>

| Phases | Area | Key Result |
| :---: | :--- | :--- |
| 1–3 | Infra, Tier 1, Qdrant RAG, SLM, Validator, initial blocklist/UI | Fail-open `200`; closed-loop `403` |
| 4–8 | 660-event benchmark, RT-01..06, 100-round gauntlet, Breaker R1 + ONNX guard | `0/6` vuln · `100/100` · `14/14` |
| 9–14 | First GPU run, OWASP LLM 2025, Breaker R2–R4, GPU re-benchmark | `10/10` · `7/7` · `8/8` · `2,518 ms` |
| 15–21 | Active deception, `1h` window, OWASP Top 10, Redis state, BOLA, CPU/GPU tuning | `0.283 ms` benign · `1,849 ms` warm |
| 22–28 | Autopilot ladder, ledger, `guard-proxy`, webhooks, allowlist, Advisor, `DECEIVE` | `88/88` tests |
| 29–34 | Auth/RBAC, hot-reload, self-test, posture, Console v2 redesign, CIDR/simulator | `103/103` tests |
| 35–37 | Security audit (15 fixes), ReDoS/IP-pinning, non-root containers, GPU benchmark | `139/139` tests · `1,967.7 ms` |
| 38–41 | Scoped tokens/revocation, Playwright E2E, air-gap kit, rate limits, custom rules | **`161/161`** tests · **`6/6`** E2E |

</details>
