# Contributing to oh-my-security

Thank you for helping improve `oh-my-security`.

## Development Workflow (Docker-First)

All tests, builds, and benchmarks run inside Docker — host Python or Node.js installs are not required.

```bash
# Unit & integration tests
docker compose --profile test run --rm --build test-runner

# Headless Chromium browser E2E (zero external requests)
docker compose --profile e2e run --rm --build e2e-browser

# Offline 660-event benchmark & adversarial checks
docker compose --profile benchmark run --rm --build benchmark
```

## Adding Detection Rules, Packs & Knowledge Docs

- **External detection packs:** Place JSON pack files in a mounted directory (`RULE_PACKS_DIR=/app/packs`). See [deploy/packs/example-pack.json](deploy/packs/example-pack.json) for the supported schema (`custom_rules`, `route_policies`, `canaries`, and `knowledge_docs`).
- **Built-in RAG knowledge:** Add MITRE/policy JSON entries under `blue-core/rag/knowledge_base/`.
- **Benchmarks:** Include a paired attack case and benign control when adding new detection logic so recall and false-positive rate (`0.00% FPR` target) stay verifiable.

## Architectural Invariants for Pull Requests

Every PR must preserve these core guarantees:
1. **100% Air-Gapped UI:** Do not add external CDN links, remote fonts, scripts, or telemetry to `soc-dashboard/`.
2. **Out-of-Band & Fail-Open:** Any Redis, SLM, webhook, or SIEM lookup in `guard-proxy/`, `target-api/`, or `blue-core/` must use bounded timeouts and fail open.
3. **Legal Active Defense Only:** Responses are restricted to tarpits, `@example.invalid` synthetic honey-token decoy responses, and `403` blocklist rules.
4. **Anti-Self-DoS:** Never block or trap whitelisted/internal IPs or CIDRs overlapping `WHITELIST_CIDRS`.
5. **Auth & RBAC:** Keep `X-API-Key` support alongside `HttpOnly` `aegis_session` cookies and enforce `HTTP 403` for `viewer` on mutations.
6. **Port Separation:** Keep `guard-proxy` on `${GUARD_PROXY_PORT:-8088}:8080` so `llama-server` retains `8080`.
