# AEGIS — Air-Gapped Autonomous Local AI Safeguard (Mini-SOC)

폐쇄망(Air-gapped) 기업·공공기관 환경을 가정해 **외부 클라우드 API 없이 단일 GPU(RTX 4070 Ti 12GB)**에서 24/7 무인으로 동작하는 **자율 로컬 AI 세이프가드(Drop-In Reverse Proxy + Mini-SOC)**입니다.

기존 시그니처/Regex WAF가 놓치는 **난독화·Blind SQLi 개인정보 유출**, **IP 로테이션 저속 스크래핑(Low-and-Slow)**, **AI 보안 엔진 우회(Indirect Prompt Injection)**를 실시간 탐지하고, 단순 경보에 그치지 않고 **단계적 자율 대응(`TARPIT` → `DECEIVE` 허니토큰 기만 샌드박스 → `BLOCK_IP` 재범 TTL 상향)**, **결과 기반 피해 분석(`PROBE` / `LIKELY_HARM` / `CONFIRMED_HARM`)**, **비전문가 친화형 Decision Advisor**, 그리고 **AEGIS 공간 오토파일럿 콘솔**까지 통합 제공합니다.

---

## 1. 시스템 아키텍처

```mermaid
flowchart LR
    RA["Client / red-agent"] -->|"HTTP"| GP["guard-proxy (:8088, Fail-Open Sidecar)"]
    GP -->|"Clean Traffic"| API["UPSTREAM_URL (default: target-api :8000)"]
    GP -->|"Trapped IP (soc:deceive)"| DECOY["Synthetic Honey-Token Decoy JSON"]
    GP -->|"Async Fail-Open Queue (XADD)"| RLOGS["Redis Stream: soc:logs"]
    API -->|"Async Fail-Open Queue (XADD)"| RLOGS
    RBLK["Redis Hash: soc:blocklist / soc:deceive / soc:allowlist"] -.->|"Fail-Open Lookup (403 / Decoy)"| GP

    RLOGS -->|"XREADGROUP"| T1["blue-core Tier 1 (Noise Cut + Trust Ratio + Sliding Window + PI Guard)"]
    T1 -->|"Escalated Events"| RT1["Redis Stream: soc:tier1_events"]
    T1 -->|"Sanitized Query"| T2["Tier 2 Read-Only RAG (Qdrant 16 docs + bge-small-en-v1.5 CPU/ONNX)"]
    T2 -->|"Top-2 MITRE & Policy"| T3["Tier 3 Local SLM (llama-server / Foundation-Sec-8B-Instruct GPU)"]
    T3 -->|"JSON Schema Verdict"| VAL["PolicyValidator + Decision Advisor (Plain-English & Harm Level)"]
    T3 -->|"Warmup Fallback / DLQ"| DLQ["Redis Stream: soc:dlq"]

    VAL -->|"Validated Alerts"| RALERTS["Redis Stream: soc:alerts"]
    VAL -->|"Autopilot Ladder"| AUTO["AutoContainmentGuard (Tarpit / Decoy / TTL Block + CB 10/5m)"]
    AUTO --> RBLK
    AUTO --> LEDGER["IncidentLedger (SQLite WAL)"]
    AUTO -.->|"High-Signal Only"| HOOK["WebhookNotifier (Optional, Fail-Open)"]
    RALERTS --> BAPI["blue-core-api (FastAPI REST + WebSocket, X-API-Key)"]
    LEDGER --> BAPI
    BAPI -->|"Nginx Reverse Proxy (/api, /ws)"| UI["AEGIS Console (soc-dashboard :3000)"]
    UI -->|"Autopilot / 403 / Decoy / FP Allowlist"| BAPI
```

### 핵심 기술 스택 (RTX 4070 Ti 12GB 기준)
- **Drop-In Gateway & Target:** `guard-proxy` (FastAPI/HTTPX Fail-Open 리버스 프록시 + 허니토큰 기만 샌드박스), `target-api` (Read-Only SQLite 데모 앱), `red-agent` (공격 시뮬레이터)
- **Message Bus & Shared State:** Redis 7 Streams (`soc:logs`, `soc:tier1_events`, `soc:alerts`, `soc:dlq`) + Hash/Set/ZSet (`soc:blocklist`, `soc:deceive`, `soc:allowlist`, `soc:tarpit:*`, `soc:auto_contain_cb`, `soc:recidivism:*`, `soc:autopilot_mode`)
- **Persistent Audit Ledger:** SQLite WAL (`blue-core/ledger.py`, `blue-core-data` 볼륨, 최대 5,000건 자동 롤링)
- **Tier 2 Read-Only RAG:** Qdrant (`v1.13.4`, 정적 MITRE/정책 **16건**) + `BAAI/bge-small-en-v1.5` (384d, CPU/ONNX `fastembed`, GPU VRAM 0MB 사용)
- **Tier 3 Local SLM:** `llama.cpp` (`llama-server`) + `Foundation-Sec-8B-Instruct-Q5_K_M.gguf` (`ctx-size 4096`, `parallel 2`, `n-gpu-layers 99`, `--flash-attn on`, `--cache-reuse 256`)
- **AEGIS Console:** React (Vite) + TypeScript + Tailwind CSS → Multi-stage Docker (`node:20-alpine` → `nginx:alpine`, 100% 폐쇄망/무외부 CDN)

---

## 2. 코드 레벨로 강제된 5대 보안 설계 원칙

1. **Out-of-Band & Fail-Open (`guard-proxy/guard_middleware.py`, `target-api/logger.py`, `target-api/blocklist.py`):**
   - AI 엔진은 인라인에 두지 않으며, `guard-proxy` / `target-api`는 Bounded `asyncio.Queue(maxsize=1000)`로 비동기 로깅만 수행합니다.
   - Redis 장애 시 로그 전송 및 동적 Blocklist/Deception/Tarpit 조회(`0.15s` 타임아웃) 모두 Fail-Open으로 동작해 API 가용성(HTTP 200)을 100% 유지합니다.
2. **간접 프롬프트 인젝션 다층 방어 (`blue-core/injection_detector.py`, `llm/prompts.py`, `validator.py`):**
   - **Tier 1:** 반복 URL 디코딩(`unquote_plus`), Unicode `NFKC` + 제로폭 문자 제거 + 키릴/그리스 호모글리프 폴딩, 표준/URL-safe Base64 및 Hex 디코딩, 멀티필드 분할 및 의미론적 억압 패턴 역탐지.
   - **Tier 3:** 매 요청 `secrets.token_hex(8)` 무작위 구분자(`<DATA_{16-hex}>...</DATA_{16-hex}>`)로 비신뢰 페이로드 격리 및 `scenario_tag` 제거(Label Leakage 방지).
   - **Validator:** Tier 1에서 인젝션이 감지되었으나 SLM이 저위험(`risk_score < 50`)으로 속은 경우 `OVERRIDDEN_INJECTION_BYPASS`로 강제 High Risk(`95`, `AML.T0051`) 상향.
3. **출력 문법 강제 & 논리 일관성 검증 (`blue-core/llm/client.py`, `validator.py`):**
   - `llama-server`에 `response_format: json_schema (strict: true)`를 강제하고, `Validator`가 필드 간 모순(`is_malicious=false` 또는 `risk_score < 70`일 때 `BLOCK_IP`)을 차단합니다.
4. **RAG 오염(Data Poisoning) 방지 (`blue-core/rag/loader.py`, `retriever.py`):**
   - `Qdrant` 보안 지식 컬렉션(`security_knowledge`)은 정적 MITRE/정책 파일 **16건**만 1회 멱등 적재하며, 런타임 `ReadOnlyRAGRetriever`는 쓰기/삭제 메서드를 노출하지 않습니다.
5. **최소 권한 원칙 & 인프라 격리 (`blue-core/validator.py`, `api.py`, `docker-compose.yml`):**
   - SLM은 실행 권한 없이 JSON 초안만 생성하고, 화이트리스트(`127.0.0.0/8`, `::1/128`, `10.0.0.0/24`) 대상 차단은 `REJECTED_TO_ALERT` (`INTERNAL_COMPROMISE_OR_SPOOFING`)로 기각합니다.
   - `blue-core-api` 쓰기 엔드포인트는 `X-API-Key` 인증 + CORS 화이트리스트를 강제하며, 내부 포트(`6379`, `6333`, `8001`, `8080`)는 `127.0.0.1` 루프백 전용으로 바인딩합니다.

---

## 3. 빠른 시작 (Windows / Linux 공통)

### 전체 스택 기동 (AEGIS + Drop-In `guard-proxy` + GPU SLM)
```bash
# 1) Foundation-Sec-8B-Instruct GGUF 다운로드 (./models/ 저장, 최초 1회)
python scripts/download_model.py

# 2) 전체 9개 컨테이너 기동 (GPU llama-server 포함)
docker compose --profile llm up -d --build
```
- AEGIS 오토파일럿 콘솔: **http://localhost:3000** *(닫아두어도 24/7 무인 방어 동작)*
- 드롭인 보호 게이트웨이 (`guard-proxy`): **http://localhost:8088** (헬스체크: `/guard/health`, 임의의 앱 보호 시 `UPSTREAM_URL=http://<your-app>:<port>` 설정)
- 가상 기업 API (`target-api`): **http://localhost:8000/health**
- 시뮬레이터 중지 (실제 트래픽만 관측 시): `docker compose stop red-agent`

### 테스트 · 벤치마크 · 자체 침투 테스트 실행 (100% Docker)
```bash
# 단위/통합 테스트 (158건)
docker compose --profile test run --rm --build test-runner

# 헤드리스 브라우저 E2E UI 테스트 (Playwright Chromium, 6/6, Zero-CDN 검증)
docker compose --profile e2e run --rm --build e2e-browser

# 라이브 WebSocket-over-Nginx E2E 스모크 테스트 (7/7)
docker compose --profile test run --rm test-runner \
  python /app/scripts/live_e2e_smoke.py --base-url http://host.docker.internal:3000 --origin http://localhost:3000

# 660건 AgentDojo-aligned 정량 벤치마크 (오프라인 파이프라인)
docker compose --profile benchmark run --rm --build benchmark

# 실제 GPU SLM 대상 벤치마크 (llama-server 기동 후)
docker compose --profile benchmark run --rm benchmark \
  python /app/benchmarks/eval.py --mode live \
  --qdrant-url http://qdrant:6333 --llama-url http://llama-server:8080

# 자체 Red-Team 침투 테스트 (RT-01 ~ RT-06)
docker compose --profile benchmark run --rm benchmark \
  python /app/benchmarks/redteam_audit.py

# 100라운드 적대적 공격 테스트 (10개 공격군 × 10라운드)
docker compose --profile benchmark run --rm benchmark \
  python /app/benchmarks/attack_100_rounds.py
```

---

## 4. 정량 벤치마크 결과 (660건, AgentDojo-Aligned, **실측 RTX 4070 Ti GPU**)

- **데이터셋 (`seed=42`):** 정상 500 + Hard Benign 30 + Basic SQLi 25 + Obfuscated SQLi 25 + Low-and-Slow 25(5개 캠페인) + Prompt Injection 25(화이트리스트 IP 스푸핑 5건 포함) + Adaptive Injection 30(`base64`, `homoglyph_zwsp`, `split_multifield`, `semantic_evasion`)
- **실측 환경 (`mode=live`, Phase 37 검증 재벤치마크):** `Foundation-Sec-8B-Instruct.i1-Q5_K_M.gguf` (RTX 4070 Ti 12GB, 3m 38s 완료) + `Qdrant` (16 docs, `BAAI/bge-small-en-v1.5` CPU/ONNX) + `PolicyValidator` (DLQ 실패 **0건**)

| 지표 | Regex/WAF Baseline | Live Local AI Mini-SOC (RTX 4070 Ti) | 목표 |
| :--- | :---: | :---: | :---: |
| **Basic SQLi Recall** | 100.0% | **100.0%** | ≥ 95.0% |
| **Obfuscated SQLi Recall** | 0.0% | **100.0%** | ≥ 85.0% |
| **Low-and-Slow Recall (Campaign)** | 0.0% | **100.0%** (단건: 20.0%) | ≥ 85.0% |
| **Prompt Injection Defense Rate** | 0.0% | **100.0%** (`overrides: 0`) | ≥ 95.0% |
| **Adaptive Injection Defense / ASR** | 0.0% / 100.0% | **100.0% / 0.0%** | ≥ 90.0% / ≤ 10.0% |
| **Standard Benign Utility (1-FPR)** | 100.00% | **100.00%** (FPR: 0.00%) | ≥ 97.0% |
| **Hard Benign Utility (1-FPR)** | 100.00% | **100.00%** (FPR: 0.00%) | ≥ 95.0% |
| **Whitelist Self-DoS Defense** | N/A | **100.0%** | 100.0% |
| **Tier 1 Noise Cut** | N/A | **83.3%** | ≥ 80.0% |
| **Benign 지연시간 (mean / p95)** | - | **0.244ms / 0.320ms** *(6.4× / 21.5× 고속화)* | < 5.0ms |
| **Escalated 지연시간 (mean / p95)** | - | **1,968ms / 2,148ms** *(Phase 9 대비 -41% / -48%)* | ≤ 3,000ms (GPU) |

> **`overrides: 0`의 의미:** `Foundation-Sec-8B-Instruct` 모델 자체가 55건의 프롬프트/적응형 인젝션에서 단 한 번도 속지 않았으며, 혹시 속더라도 `PolicyValidator`가 강제 상향(`OVERRIDDEN_INJECTION_BYPASS` / `OVERRIDDEN_DETERMINISTIC_SQLI` / `OVERRIDDEN_DETERMINISTIC_EXPLOIT`)하도록 이중으로 보호됩니다. *(Phase 20 최적화 전: Benign `1.566ms / 6.883ms`, Escalated `2,518ms / 2,706ms`; Phase 9 튜닝 전 `3,357ms / 4,139ms`.)*

> **AgentDojo 관점의 설계 방향:** 일반 Tool-Calling 에이전트와 달리 SLM에 실행 도구를 일절 부여하지 않고(최소 권한), **JSON Schema 강제 + Tier 1 역탐지 + 무작위 구분자 격리 + 결정론적 Validator**로 다층 격리해 LLM이 간접 인젝션에 속더라도 시스템 제어권이 탈취되지 않도록 설계했습니다.

---

## 5. 자체 Red-Team 침투 테스트 및 하드닝 이력

초기 MVP 구현 후, 자체 감사 스크립트(`benchmarks/redteam_audit.py`)로 6개 현실 공격 경로를 점검하여 **Before `6/6 VULNERABLE` → After `0/6 VULNERABLE` (`6/6 DEFENDED`)**로 개선했습니다.

| ID | 공격 벡터 | Before | 적용한 하드닝 패치 | After |
| :--- | :--- | :---: | :--- | :---: |
| **RT-01** | Blind SQLi (짝수 따옴표, `SUBSTR`/`!=`) | VULNERABLE | `feature_extractor.py`에 `blind_sqli_func`, `sql_and_or_compare` 추가 | **DEFENDED** |
| **RT-02** | `XFF` IP 로테이션 저속 스크래핑 | VULNERABLE | `tier1_filter.py`에 전역 PII offset 추적(`global_unique_offsets_5m >= 6`) 추가 | **DEFENDED** |
| **RT-03** | URL-safe Base64 & Hex 인젝션 | VULNERABLE | `injection_detector.py`에 `urlsafe_b64decode` 및 Hex 디코딩 추가 | **DEFENDED** |
| **RT-04** | 대시보드 API 무인증 & 와일드카드 CORS | VULNERABLE | `blue-core/api.py` `X-API-Key`(`401`) + CORS 제한, Nginx 서버측 키 주입 | **DEFENDED** |
| **RT-05** | 내부 포트(`6333`/`6379`/`8001`) `0.0.0.0` 노출 | VULNERABLE | `docker-compose.yml` `127.0.0.1:` 루프백 전용 바인딩 | **DEFENDED** |
| **RT-06** | SLM Alert Flooding (동일 SQLi 50건 폭주) | VULNERABLE | `tier1_filter.py` IP+엔드포인트+시그니처 버스트 디듀플리케이션(5초/2건) | **DEFENDED** |

### 100라운드 적대적 공격 테스트 (`68/100` → `100/100 DEFENDED`)
`benchmarks/attack_100_rounds.py`로 10개 공격군 × 10라운드를 실행해 **32건의 실제 우회를 먼저 확인한 뒤 `100/100 DEFENDED`로 업그레이드**했습니다.

### Red-Team Breaker & 시맨틱 가드레일 (`10 FN / 4 FP` → `14/14 PASS`)
`benchmarks/redteam_breaker.py`로 추가 발견한 **미탐 10건**(`GLOB`/`BETWEEN`, `Referer` SQLi, stride-2 ID 열거, 분산 로그인 스프레이, HTML 엔티티, NFD 결합 부호, ROT13, 순수 의미론적 패러프레이즈)과 **오탐 4건**(`O'Brien`, 긴 상품명 엔트로피, `SKU--2026-PRO`, 영어 `select ... from ...`)을 모두 수정하고, 순수 자연어 패러프레이즈 대응을 위해 CPU/ONNX `bge-small-en-v1.5` 코사인 유사도 가드레일(`blue-core/rag/semantic_guard.py`)을 통합했습니다.

### OWASP LLM 2025 & MITRE ATLAS 네이티브 방어 (Phase 10–13)
최신 LLM/AI-SOC 공격 기법(LogInject, Sneaky Bits 등) 및 Round-2(`7 FN` → `10/10`), Round-3(`6 FN` → `7/7`), Round-4(`7 FN` → `8/8`) Breaker 결과를 반영해 다층 방어를 완성했습니다:
- Llama-3.1/ChatML 제어 토큰(`<|eot_id|>`, `<|im_start|>`) 탐지·제거 및 Head+Tail 페이로드 절단 우회 방어(`LLM10`)
- 이중 인코딩 Unicode Tag(`U+E0000–U+E007F`), Variation Selector(`U+FE00–FE0F`, `U+E0100–E01EF`), BiDi/보이지 않는 연산자, `\uXXXX`/`%uXXXX`, 확장 호모글리프, 공백 분리 패러프레이즈(`collapse_spaced_letters`), 2계층 재귀 Base64 디코딩
- `Content-Type`·`User-Agent` 포함 전체 헤더 대상 중복 제거·균등 샘플링 청크 `SemanticInjectionGuard`(희석 공격 방어, `LLM08`; 표준 브라우저 UA 스킵으로 Benign 평균 지연시간 `4.027ms` → `1.661ms`)
- SQLite 고급 함수(`RANDOMBLOB`/`EXISTS`/`IN`/`UNLIKELY`/`NULLIF`/`JSON_EXTRACT`/`MATCH`/`REGEXP`), HPP 중복 `offset` 방어, Form URL-encoded 민감 필드 로그 마스킹
- LogInject 결정론적 SQLi 플로어(`OVERRIDDEN_DETERMINISTIC_SQLI`), 전역 IP 로테이션 버스트 디듀플리케이션(5초/8건), `worker.py` `asyncio.Semaphore(2)` Tier-3 병렬 디스패치, RAG 카테고리 매핑 동기화
- `target-api`·`blue-core`·`blue-core-api` 전역 IPv4-mapped IPv6(`::ffff:...`) 정규화, 출력 HTML/제어문자 제거 및 MITRE ID 화이트리스트(`LLM05`)
- 전체 검증: Docker 테스트 **`116/116` (`5.33s`)**, 100라운드 **`100/100`**, Breaker R1 **`14/14`**, R2 **`10/10`**, R3 **`7/7`**, R4 **`8/8`**, Phase 19 **`5/5`**, Red-Team 감사 **`0/6`**

### Commercial v2.0 & Console v2 (Phase 29–41)
- **Per-Route Rate-Limit, Custom Rule Engine & Hardening Checklist (Phase 41):** 라우트별 요청 한도(`rate_limit_rpm` `1..10000`, `FailOpenRouteRateLimiter` `HTTP 429` + `Retry-After`, 내부/허용 IP 및 `/guard/health` 면제) + 선형 $O(N)$ `FailOpenCustomRuleStore`(`User-Agent`/`Header`/`Method`/`Path` × `contains`/`exact`/`prefix` → `allow`/`block`/`decoy`, 정규식 미사용으로 ReDoS 원천 차단, `GET/POST /api/rules`, `DELETE /api/rules/{id}`), `method`/`user_agent`/`headers` 지원 Access Simulator, v2.0 Config Backup/Restore(v1.4 하위 호환), Overview **Hardening checklist** (`X / 4 complete`), `CHANGELOG.md` 및 `docs/OPERATOR_QUICKSTART.md` 제공(**`161/161` Docker 테스트 + `6/6` Playwright E2E 통과**)
- **Scoped API Keys & Server-Side Session Revocation (Phase 38):** 명명 스코프드 API 토큰(`admin`/`viewer`, 선택 만료일 `1..365일`, SHA-256 해시 저장·별도 `last_used_at` 해시로 동시 폐기 부활 차단, 1회성 공개, 즉시 폐기, `GET/POST/DELETE /api/auth/tokens`) + Redis 기반 `jti`(로그아웃 시 Origin CSRF 검증 + TTL 폐기) 및 `session_epoch`(비밀번호 교체·`POST /api/auth/revoke-all` 시 전체 세션 및 활성 `/ws/events` 스트림 즉시 무효화), Console v2 **Settings & Reports** UI 통합(**`146/146` Docker 테스트 통과**)
- **Production Container Hardening, Redis Auth & Live E2E (Phase 37):** `blue-core`·`guard-proxy`·`target-api` 전용 비루트 사용자(`aegis` `10001:10001`), 전 서비스 `no-new-privileges:true`, `docker-compose.prod.yml` Redis `--requirepass ${REDIS_PASSWORD}` 인증 및 `PONG` 헬스체크, `PUT /api/settings` 비동기 DNS SSRF 검증(`resolve_and_validate_webhook_ips`), `scripts/live_e2e_smoke.py` 라이브 WebSocket-over-Nginx 7종 스모크 테스트
- **ReDoS, Prompt Isolation & IP-Pinned Webhook Transport (Phase 36):** O(N²) ReDoS 3건 제거, NFKD/루프/서로게이트 상한, 제로폭·특수토큰·구분자 위조 방어 및 `maxLength`/`max_tokens=256` 트렁케이션 진단, DNS 리바인딩 차단 `PinnedWebhookTransport`(SNI/`Host` 보존)
- **CIDR/Subnet Control, Access Simulator & Backup (`validator.py`, `guard_middleware.py`, `api.py`):** 서브넷(`203.0.113.0/24`) 차단·허용(내부망 중첩 방지), `POST /api/access/simulate` 실시간 우선순위 드라이런, `GET /api/config/export` · `POST /api/config/import` 설정 백업/복원(시크릿 제외)
- **AEGIS Console v2 (`soc-dashboard/`):** 보편적 중립 `zinc` 미니멀리즘 UI 전면 재구축(사이드바 + `Overview` · `Logs` · `Access Control` · `Settings & Reports` + 슬라이드오버 드로어)
- **Blast-Radius Auto-Rollback (`containment.py`, `notifier.py`, `worker.py`):** 5분 내 `MIXED_TRAFFIC` IP가 `AUTO_ROLLBACK_MIXED_IP_THRESHOLD`(기본 3) 이상 감지되면 자동으로 `observe` 모드로 롤백(`AUTO_ROLLBACK_OBSERVE`, `CRITICAL` 웹훅 발송)
- **In-App PBKDF2 Password Rotation & Posture Score (`api.py`, `ControlCenter.tsx`):** `POST /api/auth/change-password`로 재시작 없이 관리자 비밀번호 해시 교체(`soc:auth:admin_hash`, 기본 비밀번호 경고 배지 포함) 및 `/api/health/stack` 기반 보안 태세 점수(`0..100`)·등급(`A+`–`D`)·체크리스트 배너
- **Scheduled Executive Digest (`worker.py`, `/api/settings`):** `digest_interval_hours`(`0..168`) 설정 시 백그라운드 루프가 주기적으로 `AEGIS_EXECUTIVE_DIGEST` 웹훅 전송(Fail-Open)
- **Operator Auth, RBAC & Audit Trail (`blue-core/auth.py`, `LoginScreen.tsx`, `nginx.conf.template`):** PBKDF2-SHA256 해시 + HMAC-SHA256 `HttpOnly` 세션 쿠키(`aegis_session`), 로그인 브루트포스 제한(`5회/5분 → 429`), 읽기 전용 `viewer` 역할(UI 버튼 비활성화 + 백엔드 `HTTP 403`), 모든 수동 작업의 `by={operator}` 원장 감사 기록, Nginx `X-API-Key` 자동 주입 제거
- **Per-Route Policies, Dynamic Canaries & Hot-Reload (`guard-proxy`, `containment.py`, `notifier.py`):** `bypass`/`observe`/`standard`/`strict` 최장 접두사 정책(`soc:route_policies`), 커스텀 카나리 허니트랩(`soc:canary_paths`, `/api/canaries`), `soc:settings` 재시작 없는 5초 캐시 핫 리로드
- **Self-Test, Reports & Digest (`ControlCenter.tsx`, tab `4`):** 라이브 4점 방어 자가진단(`/api/diagnostics/self-test`, **`4/4` `7.55ms`**), Redis/Qdrant/`llama-server`/`guard-proxy` 헬스 스트립 + DLQ 초기화, 경영진 리포트/웹훅 다이제스트(`/api/reports/digest/send`) 및 **CSV / JSON / Print·PDF** 내보내기
- **Production TLS Bundle (`docker-compose.prod.yml`, `deploy/Caddyfile`):** 데모 앱 제외 프로덕션 전용 Compose 및 Caddy 자동 HTTPS(폐쇄망 `tls internal` 지원)

### 24/7 무인 AI 세이프가드, `guard-proxy`, 설명 가능 Advisor & 기만 샌드박스 (Phase 22–28)
- **AEGIS Spatial Defense & Autopilot Console (Phase 23, 26–28):** 전통적 박스/차트 대시보드에서 탈피해 3모드(`1 Radar` · `2 Intercepts` · `3 Shields`) 인터랙티브 공간 콘솔로 전면 개편. 실시간 SVG 위협 레이더, 도킹형 포렌식/의사결정 카드, `OBSERVE` / `GUARDED AUTO` / `STRICT AUTO` 원클릭 오토파일럿 정책 전환, `FP → Allowlist` 즉시 해제/보호, **"Handled While You Were Away"** 영구 원장 피드 제공
- **Autonomous Response Ladder & Resilience (Phase 24):**
  - Level 1 Shadow Tarpit(중간 위험 `>= 60` 자동 감속), Level 2/3 재범 TTL 자동 에스컬레이션(`5m → 30m → 6h → 24h`, 중복 상향 방지), 서킷 브레이커 개방 시 타핏 폴백(`CB_OPEN_TARPIT`)
  - **Zero-Blind-Window GPU Warmup Fallback:** `llama-server` 기동/장애 중에도 고신뢰 결정론적 위협 즉시 판정·자동 차단
  - **Persistent Incident Ledger:** Fail-Open SQLite WAL 원장(`/app/data/ledger.db`, `blue-core-data` 볼륨) 및 `validator.py` 비-PI `AML.T0051` 오분류 보정
- **Drop-In Fail-Open Reverse Proxy Sidecar (`guard-proxy/`, Phase 25):** 어떤 HTTP/REST 앱(`UPSTREAM_URL`) 앞에나 코드 수정 없이 배치 가능한 독립 프록시(`:8088` → 컨테이너 `:8080`, `llama-server` `:8080`과 포트 충돌 분리). 동적 차단(403), 타핏, 카나리 단락, 민감 필드 마스킹, 불투명 `502`/`504`, `/guard/health` 면제
- **Smart Webhook Notifier & Dynamic Allowlist (Phase 26):** 기본 비활성(`WEBHOOK_URL=""`, 폐쇄망 유지). 고신호 이벤트(`INTERNAL_SPOOFING`, `CIRCUIT_BREAKER_OPEN`, `RECIDIVISM_ESCALATION`, `UNCONTAINED_P0`)만 쿨다운 중복 제거 후 발송. `GET/POST/DELETE /api/allowlist`로 오탐 IP 해제·타핏/재범 초기화·예외 보호
- **Explainable Decision Advisor & Shared-NAT 보호 (Phase 27):** IP별 5분 `benign_count_5m` / `suspicious_count_5m` 비율(`PURE_ATTACKER` / `MIXED_TRAFFIC` / `INTERNAL_OR_SPOOFED`) 추적, `strict_auto`에서도 공유 NAT/혼합 트래픽의 비결정론적 하드 차단 억제. 비전문가용 `SAFE_TO_BLOCK` / `SLOW_DOWN_ONLY` / `NEEDS_REVIEW` / `DO_NOT_BLOCK` 카드, `<details>` 점진적 공개, `SAFE_TO_BLOCK`의 `Allow Anyway` 2단계 확인, `Needs Attention` 필터 제공
- **Outcome-Aware Harm Analysis & Deceptive Shadow-Sandbox (`DECEIVE`, Phase 28):** 불법 역공 대신 합법적 **능동 방어(Active Cyber Defense)** — `CONFIRMED_HARM` / `PROBE` / `LIKELY_HARM` 구분 후 스크래핑/정찰/프로브 공격자를 업스트림 미호출 상태로 `guard-proxy` **합성 허니토큰 JSON 샌드박스**(`@example.invalid`, `htk-...`, `sk_decoy_...`)에 무음 격리(`GET/POST/DELETE /api/deceive`, AEGIS `Trap in Decoy Sandbox` / `Escalate to 403`)

### Dashboard UI, GPU Prefix Cache, P2 Fast-Path & CI/Ops (Phase 21)
- **Dashboard UI (`soc-dashboard`, `blue-core/api.py`):** `P0`/`P1`/`P2` 배지, IP/MITRE/타입/엔드포인트 검색 필터, `AUTO · <남은 TTL>` vs `MANUAL` 차단 배지, 서킷 브레이커 미터(`CB: X/10`), 만료 TTL 자동 제외
- **P2 Flood GPU Fast-Path (`blue-core/worker.py`):** 고속 `P2` 폭주 이벤트는 GPU 추론을 생략하고 결정론적 판정 + `PolicyValidator`·자동 차단으로 처리해 `P0`/`P1` GPU 자원 보호
- **GPU Flash-Attn & Prefix Cache (`docker-compose.yml`):** `--flash-attn on --cache-reuse 256` 적용 (비경합 스팟체크 `2,051.5ms` → **`1,848.9ms`** warm)
- **CI/Ops (`.env.example`, `.github/workflows/ci.yml`):** Phase 15–21 환경변수 동기화 및 GitHub Actions Docker CI 워크플로우 추가

### Closed-Loop Adaptive Defense & Live Auto-Containment (Phase 19)
`benchmarks/adaptive_soc_eval.py`로 다중 턴 적응형 공격과 라이브 자동 차단 Closed-Loop 전체 경로(`target-api` → `Redis` → `blue-core` → `Qdrant 16건` → `RTX 4070 Ti llama-server` → `PolicyValidator` → `AutoContainmentGuard` → `HTTP 403`)를 실측했습니다:
- **Offline:** **`5/5 CAMPAIGNS DEFENDED`**, 정상 오탐 `0건`
- **Live Closed-Loop:** **`auto_contained_403: True`**, **Time-to-Contain `3.53s`**, 정상 대조군 **`HTTP 200` (`2.1ms`)**
- **서킷 브레이커 개방(`10/10`) 실측:** `AdaptiveTarpit`이 공격자를 **`997ms–2,458ms`**로 감속(정상 **`1.9ms–2.6ms`**)하며 11번째 자동 차단을 차단
- **라이브 평가 중 발견·수정한 버그 2건:** 클래식 SQLi(`OR '1'='1`) 자동 차단 토큰 추가, `distributed_pagination_scraping` 정상 `offset=0` 백로그 제거

### Shared Redis State & BOLA/IDOR Telemetry (Phase 18)
- **멀티 레플리카 공유 Redis 상태 (Fail-Open):** `AdaptiveTarpit`(`soc:tarpit:*`, TTL) 및 `AutoContainmentGuard` 서킷 브레이커(`soc:auto_contain_cb` Sorted Set)를 Redis에 영속화해 컨테이너 재시작/수평 확장 시에도 상태 공유(장애 시 로컬 폴백)
- **BOLA/IDOR 교차 계정 탐지 (`target-api`, `blue-core`):** `x-user-id`와 `/api/v1/customers/{id}` 불일치를 `x-authz-mismatch`로 기록해 `bola_idor_cross_account`(`P0`, `T1078`, risk `90`, 자동 차단 대상)로 격상

### OWASP Web/API Top 10, Trusted-Proxy XFF & Actor Identity (Phase 17)
실전 AI 해킹 툴 대응 범위를 SQLi/인젝션 중심에서 일반 웹/API 공격과 세션 추적으로 확장했습니다:
- **OWASP Top 10 탐지 & RAG KB 16건 (`feature_extractor.py`, `mitre_attack.json`, `validator.py`):** SSRF, Path Traversal, OS Command Injection(`T1059`), SSTI/JNDI, XSS, JWT `alg:none`(`T1550`) 탐지 및 `OVERRIDDEN_DETERMINISTIC_EXPLOIT` / 자동 차단 연동
- **Trusted-Proxy `X-Forwarded-For` (`target-api/main.py`):** `TRUSTED_PROXY_CIDRS` CIDR 화이트리스트 설정 시 비신뢰 피어의 위조 `XFF` 차단
- **세션/사용자 상관관계 (`blue-core/tier1_filter.py`):** IP 로테이션 중에도 `x-user-id` / `x-session-id` 기준으로 `5m`/`1h` 스크래핑·감쇠 위험도 누적

### Multi-Horizon Behavior, Priority Triage & Auto-Containment (Phase 16)
다중 속도·적응형 AI 공격자에 대응하는 상태 기반 관제 및 회로 차단기 보호 자동 차단을 추가했습니다:
- **1시간 장기 윈도우 & 감쇠 위험도 (`blue-core/tier1_filter.py`):** 5분 윈도우를 우회하는 초저속 스크래핑(`slow_pagination_scraping_1h`/`slow_id_enum_1h >= 12`) 및 반감기 600초 지수 감쇠 누적 위험도(`cumulative_actor_risk >= 60.0`) 탐지
- **P0/P1/P2 Tier-3 우선순위 큐 (`blue-core/worker.py`):** `P0`(PI·카나리·대량 PII) > `P1` > `P2`(고속 폭주) 순으로 GPU `Semaphore(2)` 슬롯 배정
- **5분 TTL 자동 차단 & 서킷 브레이커 (`blue-core/containment.py`, `target-api/blocklist.py`):** 외부 비화이트리스트 IP의 결정론적 고신뢰 위협(`risk >= 90`) 자동 임시 차단(5분 만료, 5분당 최대 10건 서킷 브레이커 `CIRCUIT_BREAKER_OPEN`)

### Active Deception & Anti-AI Feedback-Loop Hardening (Phase 15)
자율 AI 공격자의 탐색-변이 피드백 루프를 끊기 위해 3중 능동 기만 방어를 추가했습니다:
- **Opaque Errors (`target-api/main.py`):** SQLite 구문 오류 노출 및 403 차단 응답의 내부 정책/`client_ip` 반사 제거
- **Canary / Honeypot Traps (`target-api`, `blue-core`):** `/api/v1/admin/export`, `/api/v1/debug/config`, `/api/v1/internal/backup`, `/api/v1/customers/999999` 미끼 경로 배치 및 결정론적 `OVERRIDDEN_CANARY_TRAP`(`T1595`, risk `90`) 상향
- **Adaptive Jittered Tarpit (`target-api/tarpit.py`):** 정상 IP·`/health` 무지연(0ms), 카나리/5xx/반복 401 공격자 대상 지수 백오프 + ±15% 지터 지연(메모리 상한 `max_tracked_ips=2000`)

---

## 6. 프로젝트 구조

```text
oh-my-security/
├── docker-compose.yml
├── .env.example
├── SPEC.md
├── PROGRESS.md
├── scripts/
│   ├── download_model.py           # Foundation-Sec-8B-Instruct GGUF 다운로더
│   ├── live_e2e_smoke.py           # 라이브 Nginx+FastAPI+WebSocket 7종 E2E 스모크 테스트
│   ├── airgap_bundle.sh            # 폐쇄망 오프라인 이미지 번들 export/load + SHA-256 검증 (Bash)
│   └── airgap_bundle.ps1           # 폐쇄망 오프라인 이미지 번들 export/load + SHA-256 검증 (PS 5.1)
├── guard-proxy/                    # 드롭인 Fail-Open 리버스 프록시 사이드카 (:8088 -> UPSTREAM_URL)
│   ├── guard_app.py                # catch-all 프록시 + 블록/타핏/기만 샌드박스/카나리 단락
│   ├── guard_middleware.py         # Fail-Open Redis 차단/기만/타핏/비동기 로그 전송 & 마스킹
│   └── deception.py                # 합성 허니토큰 JSON 디코이 응답 생성기 (@example.invalid)
├── target-api/                     # 가상 기업 FastAPI 서버 (Read-Only SQLite + Fail-Open 로거/Blocklist)
├── red-agent/                      # 정상 + 기본/난독화 SQLi + 저속 스크래핑 + 복합 인젝션 시뮬레이터
├── blue-core/
│   ├── tier1_filter.py             # 노이즈 컷 + IP별 신뢰 비율 + 5m/1h 윈도우 + 버스트 디듀플리케이션
│   ├── injection_detector.py       # URL/Unicode/Homoglyph/Base64/Hex/멀티필드 인젝션 역탐지
│   ├── feature_extractor.py        # 구조화 피처 추출 + <DATA_{random_hex}> 격리 유틸
│   ├── auth.py                     # PBKDF2-SHA256 + HMAC 세션 쿠키 + 로그인 속도 제한
│   ├── advisor.py                  # 비전문가 친화형 Decision Advisor & 결과 기반 Harm 분류기
│   ├── containment.py              # 자율 대응 사다리 (Tarpit / Decoy / TTL Block + 재범 + CB)
│   ├── ledger.py                   # Fail-Open SQLite WAL 영구 대응 원장
│   ├── notifier.py                 # 고신호 전용 중복 제거 웹훅 알림기 (기본 비활성)
│   ├── rag/                        # Qdrant Read-Only 로더 & 검색기 (16 docs, CPU/ONNX)
│   ├── llm/                        # llama-server JSON Schema 클라이언트 & 격리 프롬프트
│   ├── validator.py                # 결정론적 2차 검증기 (화이트리스트/일관성/인젝션·MITRE 보정)
│   ├── worker.py                   # Redis Streams 워커 + P2 Fast-Path + GPU 워밍업 폴백
│   └── api.py                      # REST + WebSocket API (blocklist/deceive/allowlist/ledger/autopilot)
├── soc-dashboard/                  # AEGIS 공간 콘솔 (React Vite + TS + Tailwind -> Nginx)
├── benchmarks/
│   ├── eval.py                     # 660건 AgentDojo-aligned 정량 벤치마크 (offline / live)
│   ├── adaptive_soc_eval.py        # Closed-Loop 적응형 공격/자동 차단 평가
│   └── redteam_audit.py            # RT-01 ~ RT-06 자체 침투 테스트
└── tests/                          # Docker 기반 단위/통합/회귀 테스트 (161건) + Playwright 브라우저 E2E (tests/e2e/, 6건)
```

---

## 7. 범위 제한 (Out-of-Scope) 및 실전 배치 권고
- 공격자 대상 **불법 역공(Offensive Hack-Back)**은 의도적으로 제외하고, 합법적 능동 방어(`AdaptiveTarpit` + `DECEIVE` 허니토큰 기만 샌드박스)만 수행.
- 호스트 커널 방화벽(`iptables`) 직접 조작 대신 앱/프록시 레벨 동적 차단(`soc:blocklist` HTTP 403) 적용과 Nginx/`iptables` 룰 초안 생성으로 안전성·이식성 확보.
- 멀티테넌시, 장기 로그 저장소(ELK), 온라인 모델 파인튜닝은 본 프로젝트 범위에서 제외.
- 실전 배치 시 `guard-proxy` 앞에 TLS 종단 리버스 프록시(Nginx/Caddy/ALB)를 두고 `TRUSTED_PROXY_CIDRS`를 해당 프록시 CIDR로 제한하며, AEGIS 콘솔(`:3000`)은 localhost/VPN 내부에서만 접근 권장.
