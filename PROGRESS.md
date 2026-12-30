# Project Progress Log

Concise engineering record of milestones across **Phases 1–41** (`v2.0.0`).
For usage and deployment instructions, see [README.md](README.md) and [docs/OPERATOR_QUICKSTART.md](docs/OPERATOR_QUICKSTART.md).

## Current Snapshot (`v2.0.0`)

| Area | Status |
| :--- | :--- |
| **Completed Phases** | Phases 1–41 (Commercial v2.0 + Console v2 + Air-Gap Ops Kit) |
| **Hardware Baseline** | RTX 4070 Ti (12 GB VRAM) · `Foundation-Sec-8B-Instruct` Q5_K_M + CPU/ONNX `bge-small-en-v1.5` |
| **Unit / Integration Tests** | **`161 / 161` passing** (`docker compose --profile test run --rm --build test-runner`, `5.96s`) |
| **Browser E2E Tests** | **`6 / 6` passing** (`docker compose --profile e2e run --rm --build e2e-browser`, `9.81s`) |
| **Live GPU Benchmark (660 events)** | **100.0%** Recall · **0.00%** FPR · **0.0%** ASR · **83.3%** noise cut · **0.244 ms** benign mean · **1,967.7 ms** GPU mean · `0` DLQ |
| **Default Dev Login** | `admin` / `aegis-admin` (rotate in **Settings & Reports → Operator security**) |

---

## Stage 1 — Core Pipeline, RAG/SLM & Adversarial Hardening (Phases 1–14)

| Phase | Milestone | Verified Outcome |
| :---: | :--- | :--- |
| **1** | Out-of-band infra & Tier 1 filter (`target-api`, Redis Streams, `blue-core`, `red-agent`) | Fail-open HTTP `200` with Redis down; 88% benign noise cut |
| **2** | Read-only Qdrant RAG (`13` static docs) + `llama-server` JSON Schema + `PolicyValidator` | 18/18 tests; prompt-injection override & whitelist guard |
| **3** | Obfuscated SQLi / low-and-slow / compound scenarios + dynamic `403` blocklist & initial UI | Closed-loop block → `403` / whitelist `400` / unblock → `200` |
| **4–5** | 660-event benchmark + Unicode `NFKC`/ZWSP/homoglyph/Base64/split-field hardening | 29/29 tests; **100%** recall, **0%** ASR, **0.00%** FPR |
| **6** | Red-team audit (`RT-01`..`RT-06`: blind SQLi, XFF rotation, Hex/B64, API auth, port isolation, dedup) | **`6/6` vulnerable → `0/6` vulnerable** |
| **7** | 100-round adversarial gauntlet (10 attack classes × 10 rounds) | **`68/100` → `100/100` defended** |
| **8** | Red-Team Breaker R1 + ONNX semantic paraphrase guard (`bge-small-en-v1.5`) | **`14/14` pass** (`0` FN / `0` FP) |
| **9** | First live RTX 4070 Ti 660-event GPU benchmark | `7.58 GB` VRAM, ~69 tok/s, `0` DLQ, `3,357 ms` mean (pre-tuning) |
| **10** | OWASP LLM 2025 / ATLAS hardening (control tokens, Unicode tags, BiDi, chunk dilution, head+tail, output sanitize) | 37/37 tests; **100%** utility / **0%** ASR |
| **11** | Breaker R2 (double-encoded tags, recursive Base64, UA semantic check, SQLite funcs, IPv4-mapped IPv6 whitelist) | **`10/10` pass** |
| **12** | Breaker R3 (canonical IP in `target-api`/`api.py`, HPP `offset`, `EXISTS`/`IN`, form redaction, browser UA skip) | **`7/7` pass**; benign mean `4.027 ms → 2.066 ms` |
| **13** | Breaker R4 (variation selectors, `\uXXXX`/`%uXXXX`, LogInject SQLi floor, global dedup, `Semaphore(2)`) | **`8/8` pass**; 40/40 tests |
| **14** | Post-Phase-13 live GPU 660-event benchmark | Escalated **`2,518 ms` mean / `2,706 ms` p95** (`overrides: 0`) |

---

## Stage 2 — Active Defense, OWASP Top 10 & Performance (Phases 15–21)

| Phase | Milestone | Verified Outcome |
| :---: | :--- | :--- |
| **15** | Opaque errors, built-in canary endpoints (4 paths), adaptive jittered tarpit | 44/44 tests |
| **16** | `1h` slow-scraping window, decaying actor risk, `P0`/`P1`/`P2` lanes, `5m` TTL auto-containment + `10/5m` CB | 49/49 tests |
| **17** | OWASP Web/API Top 10 (SSRF, traversal, cmd inj, SSTI, XSS, JWT `alg:none`), KB `13 → 16`, `TRUSTED_PROXY_CIDRS`, session tracking | 53/53 tests |
| **18** | Shared Redis state (`soc:tarpit:*`, `soc:auto_contain_cb`) & BOLA/IDOR cross-account detection | 56/56 tests |
| **19** | Closed-loop adaptive eval (`adaptive_soc_eval.py`); fixed tautology auto-block & `offset=0` backlog | `5/5` campaigns; live time-to-contain **`3.53s`** |
| **20** | Tier 1 CPU optimization (LRU semantic cache, ASCII fast-path, compact prompts, MITRE remap) | Benign **`1.566 ms → 0.283 ms`**; GPU **`2,518 ms → 2,282 ms`** |
| **21** | `P2` flood GPU fast-path, `--flash-attn on --cache-reuse 256`, initial CI workflow | 63/63 tests; warm GPU spot-check **`1,849 ms`** |

---

## Stage 3 — Autonomous Safeguard, Drop-In Proxy & Advisor (Phases 22–28)

| Phase | Milestone | Verified Outcome |
| :---: | :--- | :--- |
| **22–23** | Dashboard iterations (replaced later by minimalist Console v2 in Phase 33) | Build verified |
| **24** | Response ladder (`observe`/`guarded_auto`/`strict_auto`), recidivism TTL (`5m→30m→6h→24h`), SQLite WAL ledger, GPU warmup fallback | 70/70 tests |
| **25** | Drop-in fail-open reverse proxy sidecar (`guard-proxy`, host port `:8088`) | 77/77 tests |
| **26** | High-signal deduplicated webhook notifier (disabled by default) & dynamic allowlist (`/api/allowlist`) | 80/80 tests |
| **27** | Plain-English Decision Advisor, 5m benign/suspicious trust ratio, shared-NAT `strict_auto` protection, 2-step override UX | 84/84 tests |
| **28** | Outcome-aware harm level (`PROBE`/`LIKELY_HARM`/`CONFIRMED_HARM`) & synthetic honey-token `DECEIVE` sandbox (`@example.invalid`) | 88/88 tests |

---

## Stage 4 — Commercial Appliance, Console v2 & Hardening (Phases 29–41)

| Phase | Milestone | Verified Outcome |
| :---: | :--- | :--- |
| **29** | PBKDF2-SHA256 `HttpOnly` auth, login lockout, route policies (`soc:route_policies`), runtime settings, health/DLQ, CSV/JSON/Print reports | 92/92 tests |
| **30** | 5s hot-reload of `soc:settings`, read-only `viewer` RBAC, `by={operator}` ledger attribution, `docker-compose.prod.yml` + `deploy/Caddyfile` | 95/95 tests; `prod config -q` OK |
| **31** | Isolated 4-point defense self-test, dynamic custom canary paths (`soc:canary_paths`), on-demand executive webhook digest | 98/98 tests; self-test `4/4` |
| **32** | Blast-radius `MIXED_TRAFFIC` auto-rollback, in-app PBKDF2 password rotation, scheduled digest loop, security posture score/grade (`A+`–`D`) | 100/100 tests; live posture `85 / A` |
| **33** | **Console v2 redesign** — minimalist neutral zinc UI (`Overview`, `Logs`, `Access Control`, `Settings & Reports`, `EventDrawer`, headless `useAegis.ts`) | Bundle shrunk (CSS `-39%`, JS `-12%`); 100/100 tests |
| **34** | CIDR/subnet blocklist & allowlist (whitelist overlap check), `POST /api/access/simulate`, config backup/restore (`v1.4`) | 103/103 tests |
| **35** | **Deep security audit hardening (`F-01`–`F-15`):** auth on all read APIs + WS `Origin`, non-deterministic rollback only, path smuggling fixes, SSRF validator, XFF/CIDR/IPv6 floors, `SameSite=Strict`/CSRF `Origin`, CSV formula escape, CSP headers | 116/116 tests; live `%61pi` bypass blocked (`403`) |
| **36** | **ReDoS, prompt isolation & IP-pinned webhooks:** fixed 3 `O(N²)` regexes (`mark_as_benign`, `_COMMENT_RE`, `xss_script_payload`), NFKD/loop/surrogate caps, strict delimiter integrity, `PinnedWebhookTransport` (RFC 6066 SNI, trailing-dot fix) | 134/134 tests (real TLS SNI test); live GBNF probe `1,869 ms` |
| **37** | **Container hardening & live E2E smoke:** non-root `aegis` (`10001:10001`), `no-new-privileges`, prod Redis `--requirepass`, async DNS check in `PUT /api/settings`, `scripts/live_e2e_smoke.py` + **post-Phase-36 live GPU benchmark** | 139/139 tests; `7/7` smoke; GPU **`1,967.7 ms` mean** |
| **38** | **Scoped API keys & session revocation:** SHA-256 `admin`/`viewer` tokens (separate `last_used` hash avoiding resurrection race), `jti`/`session_epoch` revocation, mid-stream WS `1008` termination, 2-step global sign-out | 146/146 tests; live token lifecycle OK |
| **39** | **Dockerized Playwright browser E2E (`--profile e2e`):** air-gap HTTP+WS request monitor, headers, login, live WS, `EventDrawer`, self-test, Logs, Simulator+CIDR, tokens, global sign-out, viewer RBAC; added `execCommand` clipboard fallback | **`6/6` E2E** (`9.55s`); `146/146` tests |
| **40** | **Production Ops & Air-Gap Kit:** decoupled `REDIS_PASSWORD` from `REDIS_URL` (special chars supported), `scripts/airgap_bundle.sh` & `.ps1` (LF/CRLF `SHA256SUMS.txt`, traversal/tamper checks), CI `e2e-browser` job | **`153/153` tests**; `6/6` E2E; special-char Redis boot OK |
| **41** | **Commercial v2.0:** per-route fail-open rate limits (atomic Lua `INCR`/`EXPIRE`/`TTL`, `429` + `Retry-After`), linear `O(N)` custom rules (`multi_items()` header safety), enhanced simulator, `v2.0` backup (reads `v1.4`), Overview hardening checklist, `CHANGELOG.md`, `docs/OPERATOR_QUICKSTART.md` | **`161/161` tests**; **`6/6` E2E**; live `200,200,429` Lua probe |

---

## Live GPU Latency Trend (660 Events, RTX 4070 Ti 12 GB)

| Milestone | Benign Mean / p95 | Escalated GPU Mean / p95 | Recall / ASR / FPR |
| :--- | :---: | :---: | :---: |
| Phase 9 (Initial baseline) | `1.507 ms / 6.291 ms` | `3,357 ms / 4,139 ms` | `100% / 0% / 0.00%` |
| Phase 14 (Prompt & token tuning) | `1.566 ms / 6.883 ms` | `2,518 ms / 2,706 ms` | `100% / 0% / 0.00%` |
| Phase 20 (Tier 1 LRU + compact prompt) | `0.283 ms / 0.375 ms` | `2,282 ms / 2,444 ms` | `100% / 0% / 0.00%` |
| Phase 37 (Post-Phase-36 ReDoS & flash-attn) | **`0.244 ms / 0.320 ms`** | **`1,967.7 ms / 2,148.4 ms`** | **`100% / 0% / 0.00%`** |

---

## Verification Command Cheatsheet

```powershell
# Unit & integration suite (161 tests)
docker compose --profile test run --rm --build test-runner

# Playwright browser E2E suite (6 tests)
docker compose --profile e2e run --rm --build e2e-browser

# Live WS-over-Nginx smoke suite (7 checks)
docker compose --profile test run --rm test-runner python /app/scripts/live_e2e_smoke.py --base-url http://soc-dashboard:80 --origin http://localhost:3000

# Offline & live GPU benchmarks
docker compose --profile benchmark run --rm --build benchmark
docker compose --profile benchmark run --rm benchmark python /app/benchmarks/eval.py --mode live --qdrant-url http://qdrant:6333 --llama-url http://llama-server:8080

# Production Compose validation
docker compose -f docker-compose.prod.yml config -q
```
