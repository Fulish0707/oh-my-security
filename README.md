<div align="center">

# oh-my-security

**Self-hosted, air-gapped API security proxy and local AI analyzer.**

Run it in front of any HTTP/REST app on a single 12 GB GPU — no cloud APIs, no external CDNs, no code changes to your app.

`v2.5.0` · `Apache-2.0` · `Docker Compose` · `CPU-first / Optional GPU` · `196 Unit + 6 E2E Tests` · `Zero Cloud APIs`

[Quick Start](#quick-start) · [How It Works](#how-it-works) · [Features](#features) · [Testing](#testing) · [Operator Guide](docs/OPERATOR_QUICKSTART.md)

</div>

---

## How It Works

```text
  Client ──► guard-proxy (:8088) ──► Your App (UPSTREAM_URL)
                  │      ▲
      async log   │      │  live rules (fail-open)
                  ▼      │
                Redis Streams & State
                  │
                  ▼
             blue-core (worker)
   Tier 1 filter ─► Qdrant RAG ─► Local 8B SLM ─► PolicyValidator
                  │
                  ▼
            Web Console (:3000)
```

- **Fast path stays fast.** `guard-proxy` enforces allowlists, custom rules, rate limits (`429`), decoy responses, and blocklists (`403`) inline with bounded timeouts — if Redis goes down, traffic fails open.
- **AI stays out of the request path.** Logs are inspected asynchronously by a 3-tier pipeline: sub-millisecond deterministic filter → read-only Qdrant context (16 MITRE/policy docs) → local `Foundation-Sec-8B-Instruct` JSON verdict.
- **Deterministic safety net.** Every model output passes through `PolicyValidator` so prompt injection cannot downgrade real attacks and internal/whitelisted IPs can never be blocked.

---

## Features

| Layer | What You Get |
| :--- | :--- |
| **Edge Gateway** | Drop-in `guard-proxy` with per-route policies (`bypass`/`observe`/`standard`/`strict`), atomic Redis Lua rate limits (`429` + `Retry-After`), linear `O(N)` header/UA/method/path rules (no regex) with live toggle/reorder/hit counters, async off-path telemetry, path smuggling defense, and canary traps. |
| **Local Analysis** | Generic REST path-template normalization (`/users/{id}`, `/orders/{uuid}`, `/oauth/token`), decoupled Tier 1/Tier 3 `PriorityQueue`, TTL/LRU `SLMVerdictCache`, and detection for obfuscated/blind SQLi, OWASP Top 10 payloads, BOLA/IDOR, multi-horizon scraping, auth sprays, and encoded prompt injections. |
| **Safe Automation** | Switch live between `observe`, `guarded_auto`, and `strict_auto`. Graduated actions (tarpit → honey-token decoy → escalating `403` TTL), circuit breaker (`10 / 5m`), mixed-traffic rollback guard, and plain-English triage verdicts. |
| **Web Console** | Minimalist 4-page UI (**Overview**, **Logs**, **Access Control**, **Settings & Reports**) with a live **Test access** simulator, 4-step hardening checklist, 4-point self-test, PBKDF2 `HttpOnly` auth, `admin`/`viewer` RBAC, scoped API tokens, Prometheus `/metrics` + Grafana template, CEF/JSONL SIEM sink, and `v2.0` backup/restore. |

---

## Quick Start

**1. Download the local 8B model** *(~5.7 GB, one-time)*

```bash
python scripts/download_model.py
```

**2. Start the full stack**

```bash
docker compose --profile llm up -d --build
```

**3. Open the console**

| Service | Address | Notes |
| :--- | :--- | :--- |
| **Web Console** | `http://localhost:3000` | Default login: `admin` / `aegis-admin` — rotate right away in **Settings & Reports** |
| **Guard Proxy** | `http://localhost:8088` | Health check: `/guard/health` (uses `8088` so `llama-server` keeps `8080`) |
| **Demo Target API** | `http://localhost:8000` | Stop sample traffic anytime with `docker compose stop red-agent` |

> **Production TLS & Air-Gap:** Use `docker-compose.prod.yml` with `.env.example` and Caddy HTTPS, or package everything offline with `scripts/airgap_bundle.sh` / `scripts/airgap_bundle.ps1`. See **[docs/OPERATOR_QUICKSTART.md](docs/OPERATOR_QUICKSTART.md)**.

---

## Testing

Everything runs in Docker — no host Python or Node.js required.

```bash
# Unit & integration tests (196 tests)
docker compose --profile test run --rm --build test-runner

# Headless Chromium browser E2E (6 tests, zero external requests)
docker compose --profile e2e run --rm --build e2e-browser

# 660-event benchmark (offline, or add --mode live for GPU)
docker compose --profile benchmark run --rm --build benchmark
```

---

<details>
<summary><strong>Live GPU Benchmark (660 events · RTX 4070 Ti 12 GB)</strong></summary>

<br>

Measured post-Phase-36 (`benchmarks/eval.py --mode live`, `3m 38s`, `0` DLQ failures, `Foundation-Sec-8B-Instruct` Q5_K_M + CPU/ONNX Qdrant):

| Metric | Regex Baseline | Live Stack |
| :--- | :---: | :---: |
| Attack Recall (SQLi / Obfuscated / Low-and-Slow) | 100% / 0% / 0% | **100.0%** |
| Prompt & Adaptive Injection Defense | 0.0% (100% ASR) | **100.0% (0.0% ASR)** |
| Standard & Hard Benign Utility | 100.00% (0.00% FPR) | **100.00% (0.00% FPR)** |
| Whitelist Self-DoS Defense | — | **100.0%** |
| Tier 1 Noise Cut | — | **83.3%** |
| Benign Latency (mean / p95) | — | **0.244 ms / 0.320 ms** |
| Escalated GPU Latency (mean / p95) | — | **1,967.7 ms / 2,148.4 ms** |

</details>

<details>
<summary><strong>Project Structure & Ports</strong></summary>

<br>

```text
oh-my-security/
├── guard-proxy/     # Fail-open reverse proxy, rate limits, custom rules, decoy sandbox
├── blue-core/       # Tier 1 filter, RAG, SLM client, validator, containment, REST/WS API
├── soc-dashboard/   # Minimalist React/Vite/Tailwind console (Nginx, zero external CDNs)
├── target-api/      # Read-only SQLite demo target API
├── red-agent/       # Synthetic benign + attack traffic generator
├── deploy/          # Caddyfile template (supports internal air-gap TLS)
├── scripts/         # Model download, air-gap bundle (.sh/.ps1), live E2E smoke
├── benchmarks/      # 660-event eval, adaptive closed-loop eval, red-team audits
├── tests/           # 161 unit/integration tests + tests/e2e/ (6 Playwright tests)
└── docs/            # Operator quickstart guide
```

| Service | Host Port | Binding |
| :--- | :---: | :--- |
| `soc-dashboard` | `3000` | `0.0.0.0` |
| `guard-proxy` | `8088` (`GUARD_PROXY_PORT`) | `0.0.0.0` |
| `target-api` | `8000` | `0.0.0.0` |
| `blue-core-api` | `8001` | `127.0.0.1` |
| `llama-server` | `8080` | `127.0.0.1` |
| `redis` / `qdrant` | `6379` / `6333` | `127.0.0.1` |

</details>

<details>
<summary><strong>Security Guarantees & Out of Scope</strong></summary>

<br>

- **Defensive only:** Limited to tarpit delays, synthetic decoy responses (`@example.invalid`), rate limits (`429`), and blocklist rules (`403`). No offensive hack-back.
- **Air-gapped by default:** The web console loads zero external fonts, scripts, or telemetry. Webhooks are off until configured and enforce SSRF + IP-pinning checks.
- **Least privilege:** Non-root containers (`uid=10001`), `no-new-privileges`, Redis auth in production, CSP/`X-Frame-Options: DENY`, and read-only `viewer` RBAC.
- **Out of scope:** Direct kernel firewall edits (`iptables` rules are copyable drafts), multi-tenant SaaS billing, long-term SIEM retention, and online model fine-tuning.

</details>

---

**Docs:** [Operator Quickstart](docs/OPERATOR_QUICKSTART.md) · [Changelog](CHANGELOG.md) · [Progress Log](PROGRESS.md) · [Original Spec](SPEC.md)
