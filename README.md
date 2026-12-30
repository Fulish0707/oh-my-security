# Local AI Web & API Safeguard

A self-hosted, air-gapped reverse proxy and local AI threat analyzer for web apps and REST APIs. It sits in front of your upstream service, inspects traffic out-of-band on a single 12 GB GPU with zero external APIs or CDNs, and provides a minimalist operator console for monitoring and access control.

*(The web console and internal config keys use the short project name `AEGIS`.)*

## At a Glance

| Item | Details |
| :--- | :--- |
| **Deployment** | Docker Compose (`docker-compose.yml` dev / `docker-compose.prod.yml` TLS prod) |
| **Hardware Baseline** | Single NVIDIA RTX 4070 Ti (12 GB VRAM); embeddings run on CPU/ONNX |
| **Local Models** | `Foundation-Sec-8B-Instruct` (`Q5_K_M`, GPU) + `BAAI/bge-small-en-v1.5` (CPU) |
| **Data Stores** | Redis 7 (streams & live policy state), Qdrant v1.13.4 (16 static docs), SQLite WAL (audit ledger) |
| **Verification** | `161` unit/integration tests + `6` Playwright browser E2E tests (all Dockerized) |
| **Dev Ports** | Console `:3000` · Gateway `:8088` · Demo API `:8000` · API `:8001` (loopback) · SLM `:8080` (loopback) |

---

## Architecture

Traffic flows through a lightweight, fail-open reverse proxy. Detection and local LLM analysis run asynchronously on a separate worker so model latency never blocks normal requests.

```mermaid
flowchart TD
    Client["Client Traffic"] --> Proxy["guard-proxy (Fail-Open Sidecar)"]

    subgraph Edge["Inline Edge (Fast Path)"]
        Proxy -->|"Allowed / Normal"| App["Upstream App (UPSTREAM_URL)"]
        Proxy -.->|"Blocked / Decoy / 429"| Resp["403, Decoy JSON, or 429"]
    end

    subgraph Async["Async Analysis (Out-of-Band)"]
        Proxy -->|"Async Log"| Redis["Redis Streams & Policy State"]
        Redis --> Worker["blue-core (Tier 1 + RAG + 8B SLM)"]
        Worker -->|"Validated Rules"| Redis
        Worker --> Console["API & Web Console (soc-dashboard)"]
    end
```

How a request is handled:
1. **Inline enforcement (`guard-proxy`):** Checks allowlist, route `bypass`, custom rules, blocklist (`403`), per-route rate limits (`429`), adaptive tarpit, synthetic decoy sandbox, and canary paths using bounded timeouts. If Redis is down, requests fail open.
2. **Async logging:** Ships sanitized metadata and redacted body previews (`***REDACTED***`) to Redis (`soc:logs`) via a bounded background queue.
3. **3-tier local analysis (`blue-core`):** Drops benign noise in Tier 1 (< 1 ms), retrieves matching MITRE/policy context from read-only Qdrant in Tier 2, and runs structured JSON classification on local `llama-server` in Tier 3.
4. **Deterministic validation:** A policy validator checks every model verdict before logging alerts or updating Redis rules, preventing prompt-injection bypasses and internal IP blocks.

---

## Core Capabilities

### 1. Drop-In Reverse Proxy (`guard-proxy`)
- Works in front of any HTTP/REST upstream (`UPSTREAM_URL`) without modifying app code.
- **Per-route policies:** `bypass`, `observe`, `standard`, or `strict` prefix matching plus optional per-route `rate_limit_rpm` (`HTTP 429` with `Retry-After`, atomic Redis Lua counter with self-healing TTL).
- **Custom linear rules:** `allow`, `block` (`403`), or `decoy` rules matching `User-Agent`, arbitrary headers, HTTP method, or path using `O(N)` string matching (`contains` / `exact` / `prefix`, no regex).
- **Hardened ingress:** Path canonicalization (blocks `..`, `%2f`, `%5c`, `%00`, encoded ASCII tricks), `MAX_BODY_BYTES` enforcement (`413`), dynamic `Connection` header stripping, and IPv4-mapped IPv6 normalization.

### 2. Local Threat Detection (`blue-core`)
- **Tier 1 filter:** Detects obfuscated/blind SQLi, OWASP Web/API payloads (SSRF, path traversal, command injection, SSTI, XSS, JWT `alg:none`), BOLA/IDOR, canary probes, multi-horizon (`5m`/`1h`) scraping, and auth sprays.
- **Prompt-injection defenses:** Multi-pass URL/Base64/Hex/Unicode/homoglyph/zero-width normalization, ONNX semantic similarity guard, randomized `<DATA_hex>` isolation tags, and ReDoS-safe patterns.
- **Tier 2 & 3:** Read-only Qdrant knowledge base (16 static MITRE/policy entries) feeding `llama-server` with strict JSON Schema output (`maxLength` bounded) and `P2` flood / GPU warmup fast-paths.

### 3. Safe Autonomous Response & Guardrails
- **Response modes:** `observe`, `guarded_auto`, or `strict_auto` (switchable live without restarts).
- **Graduated actions:** Shadow tarpit delays, synthetic honey-token decoy responses (`@example.invalid`), and escalating temporary `403` blocks (`5m → 30m → 6h → 24h`) protected by a `10 / 5m` circuit breaker.
- **Anti-self-DoS & blast-radius safety:** Blocks/traps never apply to `WHITELIST_CIDRS` or overlapping CIDR subnets; `MIXED_TRAFFIC` spikes on non-deterministic alerts can auto-rollback autopilot to `observe`.
- **Plain-English triage:** Decision Advisor attaches harm level (`PROBE` / `LIKELY_HARM` / `CONFIRMED_HARM`), traffic profile, and recommended actions to every alert.

### 4. Web Console (`soc-dashboard`)
- **Minimalist dark UI:** 4-page layout (**Overview**, **Logs**, **Access Control**, **Settings & Reports**) with a slide-over event drawer, zero external CDNs, and strict CSP headers.
- **First-run checklist & diagnostics:** Live security posture grade (`A+`–`D`), 4-step hardening checklist, and an isolated 4-point defense self-test.
- **Access & rule tools:** Quick IP/CIDR block, allowlist, or decoy bar; route policies + rate limits; custom header/UA rules; canary traps; and a live **Test access** dry-run simulator.
- **Operator security & ops:** PBKDF2-SHA256 `HttpOnly` sessions (`SameSite=Strict`, `Secure` on HTTPS), `admin`/`viewer` RBAC, scoped API tokens (SHA-256 hashed, one-time reveal), `jti` & global session revocation, CSV/JSON/Print reports, v2.0 config backup/restore, and optional SSRF-protected/IP-pinned webhooks.

---

## Quick Start

### Local Development Stack

```bash
# 1. Download local 8B GGUF model (~5.7 GB, one-time)
python scripts/download_model.py

# 2. Start the full stack (console, proxy, demo API, Redis, Qdrant, GPU SLM)
docker compose --profile llm up -d --build
```

| Endpoint | URL | Notes |
| :--- | :--- | :--- |
| Web Console | http://localhost:3000 | Default login: `admin` / `aegis-admin` (rotate immediately in **Settings & Reports**) |
| Guard Proxy | http://localhost:8088 | Health check: `/guard/health` |
| Demo Target API | http://localhost:8000/health | Stop traffic simulator with `docker compose stop red-agent` |

> **Port note:** `llama-server` binds `127.0.0.1:8080`, so `guard-proxy` uses host port `8088` (`GUARD_PROXY_PORT`).

### Production TLS & Air-Gap Deployment

- **TLS production stack:** Configure `.env` from `.env.example` (including `UPSTREAM_URL`, `REDIS_PASSWORD`, `SOC_API_KEY`, `SESSION_SECRET`) and run `docker compose -f docker-compose.prod.yml up -d`.
- **Offline air-gap bundle:** Export/verify/load all Docker images and configs with `scripts/airgap_bundle.sh` (Linux/macOS) or `scripts/airgap_bundle.ps1` (Windows PowerShell 5.1).
- Full step-by-step instructions: **[docs/OPERATOR_QUICKSTART.md](docs/OPERATOR_QUICKSTART.md)**.

---

## Verification & Benchmarks

All tests, builds, and benchmarks run inside Docker (no host Python or Node.js required).

```bash
# Unit & integration suite (161 tests)
docker compose --profile test run --rm --build test-runner

# Headless Chromium browser E2E suite (6 tests, zero external requests)
docker compose --profile e2e run --rm --build e2e-browser

# 660-event benchmark (offline or live GPU)
docker compose --profile benchmark run --rm --build benchmark
docker compose --profile benchmark run --rm benchmark \
  python /app/benchmarks/eval.py --mode live \
  --qdrant-url http://qdrant:6333 --llama-url http://llama-server:8080

# Validate production Compose config
docker compose -f docker-compose.prod.yml config -q
```

### Live GPU Benchmark Summary (660 Events, RTX 4070 Ti 12 GB)

Measured post-Phase-36 (`benchmarks/eval.py --mode live`, `3m 38s`, `0` DLQ failures, `Foundation-Sec-8B-Instruct` Q5_K_M + CPU/ONNX Qdrant):

| Metric | Regex Baseline | Live Local Stack |
| :--- | :---: | :---: |
| Attack Recall (SQLi / Obfuscated / Low-and-Slow) | 100% / 0% / 0% | **100.0%** |
| Prompt & Adaptive Injection Defense (ASR) | 0.0% (100% ASR) | **100.0% (0.0% ASR)** |
| Standard & Hard Benign Utility (FPR) | 100.00% (0.00%) | **100.00% (0.00%)** |
| Whitelist Self-DoS Defense | N/A | **100.0%** |
| Tier 1 Noise Cut | N/A | **83.3%** |
| Benign Request Overhead (mean / p95) | — | **0.244 ms / 0.320 ms** |
| Escalated GPU Verdict Latency (mean / p95) | — | **1,967.7 ms / 2,148.4 ms** |

---

## Project Structure

```text
oh-my-security/
├── guard-proxy/          # Fail-open reverse proxy, rate limits, custom rules, decoy sandbox
├── blue-core/            # Tier 1 filter, RAG, local SLM client, validator, containment, REST/WS API
├── soc-dashboard/        # Minimalist React/Vite/Tailwind console (served by Nginx, no external CDNs)
├── target-api/           # Read-only SQLite demo target API for local testing
├── red-agent/            # Synthetic benign + attack traffic generator
├── deploy/Caddyfile      # Production TLS reverse-proxy template (supports internal air-gap TLS)
├── scripts/              # Model downloader, air-gap bundle export/load (.sh/.ps1), live E2E smoke
├── benchmarks/           # 660-event eval, adaptive closed-loop eval, red-team audit scripts
├── tests/                # 161 Dockerized unit/integration tests + tests/e2e/ (6 Playwright tests)
├── docs/                 # Operator quickstart guide
├── docker-compose.yml
├── docker-compose.prod.yml
├── CHANGELOG.md
└── PROGRESS.md
```

---

## Security & Scope Boundaries

- **Defensive only:** Responses are limited to delays (tarpit), synthetic decoy responses (`@example.invalid`), rate limits (`429`), and blocklist rules (`403`). No offensive hack-back.
- **No external calls by default:** Console ships zero external fonts, scripts, or telemetry. Outbound webhooks are disabled until configured and enforce SSRF + IP-pinning checks.
- **Out of scope:** Kernel firewall modification (`iptables` rules are generated as copyable drafts), multi-tenant SaaS billing, long-term SIEM storage, and online model fine-tuning.
- **Related docs:** [Operator Quickstart](docs/OPERATOR_QUICKSTART.md) · [Changelog](CHANGELOG.md) · [Development Log](PROGRESS.md) · [Original Spec](SPEC.md)
