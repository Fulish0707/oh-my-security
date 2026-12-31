# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `v2.x` | Yes |
| `< v2.0` | No |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities.

Instead, report privately using **GitHub Private Vulnerability Reporting** (Security tab -> Report a vulnerability) or direct contact with the repository maintainers, including:
- Affected component and version/commit
- Minimal reproduction steps or proof-of-concept request
- Expected vs. actual behavior and security impact

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Threat Model & Security Invariants

### In Scope (What `oh-my-security` Defends Against)
- **API & Web Exploits:** SQLi (including obfuscated/blind), XSS, SSTI, SSRF, OS command injection, path traversal, percent-encoding path smuggling, and JWT `alg:none` tampering.
- **Abuse & Exfiltration:** BOLA/IDOR cross-account probing, pagination scraping, bulk PII exfiltration, credential sprays, and per-route request floods (`429` + `Retry-After`).
- **AI/SLM Manipulation:** Encoded/semantic prompt injections targeting the local Tier 3 analyzer (strict delimiter isolation + deterministic `PolicyValidator` floor).
- **Operational Safety (Anti-Self-DoS):** Whitelist/internal CIDR protection, IPv4-mapped IPv6 canonicalization, auto-containment circuit breaker, mixed-traffic auto-rollback, and fail-open proxy lookups.
- **Console & Integration Hardening:** PBKDF2 password hashing, `HttpOnly`/`SameSite=Strict` sessions, `jti` and epoch revocation, `admin`/`viewer` RBAC, SSRF-guarded/IP-pinned webhooks and SIEM sinks, and 100% air-gapped UI (zero external CDNs).

### Explicit Non-Goals
- **L3/L4 Volumetric DDoS:** Deploy network-layer mitigation upstream.
- **TLS Termination:** Use `deploy/Caddyfile` (or Nginx/Traefik/Cloudflare) in front of `guard-proxy` and `soc-dashboard`.
- **Kernel/OS/Binary Zero-Days:** `oh-my-security` operates at the HTTP/API layer.
- **Offensive Counter-Measures:** Active defense is strictly limited to tarpits, synthetic `@example.invalid` honey-token decoy responses, and `403` blocklist rules.

## Deployment Hardening (Kerckhoffs's Principle)

Because this repository is public, assume attackers know all built-in canary paths, default thresholds, and static RAG documents:
1. **Rotate credentials immediately:** Replace the default `admin` password, `SOC_API_KEY`, `SESSION_SECRET`, and `REDIS_PASSWORD` before exposing any port.
2. **Enable TLS & secure cookies:** Run behind Caddy/TLS with `COOKIE_SECURE=true` and `docker-compose.prod.yml` (or `deploy/docker-compose.standalone.yml`).
3. **Mount private detection packs:** Keep instance-specific canary paths, custom rules, route policies, and private RAG knowledge outside the public repo by mounting a read-only directory to `/app/packs` and setting `RULE_PACKS_DIR=/app/packs`.
4. **Restrict Redis & internal APIs:** Never expose Redis (`6379`) or `blue-core-api` (`8001`) directly to untrusted networks.
