# Project Progress Summary: Air-Gapped Local AI Mini-SOC

> 마지막 업데이트: 2026-12-30

## 1. 확정된 아키텍처 & 하드웨어 기준
- **대상 GPU:** RTX 4070 Ti (12GB VRAM)
- **Local SLM (Tier 3):** `Foundation-Sec-8B-Instruct-Q5_K_M.gguf` (`llama-server`, `ctx-size 4096`, `parallel 2`, `n-gpu-layers 99`, `--profile llm`)
- **RAG 임베딩 (Tier 2):** `BAAI/bge-small-en-v1.5` (384d, CPU/ONNX `fastembed`, GPU VRAM 0MB 사용) + Qdrant (`v1.13.4`, Read-Only 검색기)
- **관제 대시보드:** React (Vite) + TypeScript + Tailwind CSS → Multi-stage Docker (`node:20-alpine` → `nginx:alpine`)
- **테스트 & 이식성:** Docker Named Volume(`target-api-data`, `qdrant-data`, `fastembed-cache`) + Docker 기반 `pytest`(`--profile test`) & 벤치마크(`--profile benchmark`)

---

## 2. 단계별 완료 내역

### Phase 1 — 인프라 & 비동기 파이프라인 ✅
- **파일:** `docker-compose.yml`, `.env.example`, `target-api/{db.py,logger.py,main.py}`, `blue-core/{config.py,models.py,injection_detector.py,feature_extractor.py,tier1_filter.py,worker.py}`, `red-agent/{runner.py,scenarios/}`
- **핵심 구현:**
  - `target-api`: 합성 고객 PII 60건/상품 20건 SQLite 시딩, 파괴적 SQLi 방지용 Read-Only URI(`?mode=ro`), 민감 필드 마스킹 `body_preview`(2KB), `X-Request-ID`/`X-Scenario-Tag`, Fail-Open Redis Streams 로거(`soc:logs`)
  - `blue-core` Tier 1: Consumer Group(`XREADGROUP`), IP별 1분/5분 슬라이딩 윈도우 집계, 정상 노이즈 컷오프, 다중 정규화(`unquote_plus` 포함) 인젝션 역탐지, `<DATA_{16-hex}>` 격리 래퍼
- **검증:** Docker 단위 테스트 9건 통과, `redis` 강제 중단 시 `target-api` HTTP 200 (13ms) Fail-Open 실증, 정상 노이즈 88% 차단 확인

### Phase 2 — Read-Only RAG + Local SLM + 결정론적 Validator ✅
- **파일:** `scripts/download_model.py`, `blue-core/rag/{embedder.py,loader.py,retriever.py,knowledge_base/*.json}`, `blue-core/llm/{prompts.py,client.py}`, `blue-core/validator.py`
- **핵심 구현:**
  - 정적 지식 베이스 13건(MITRE ATT&CK 8건 + 사내 보안 정책 5건) Qdrant 멱등 시딩, 쓰기 메서드 없는 Read-Only 검색기(CPU/ONNX 쿼리 ~11ms)
  - OpenAI 호환 `llama-server` `json_schema(strict=True)` 강제 출력 클라이언트 및 `scenario_tag` 프롬프트 누출 차단
  - 결정론적 `PolicyValidator`: 인젝션 우회 강제 상향(`OVERRIDDEN_INJECTION_BYPASS`), 필드 일관성(`REJECTED_INCONSISTENT`), 화이트리스트/스푸핑 방어(`REJECTED_TO_ALERT` + `INTERNAL_COMPROMISE_OR_SPOOFING`), 단일 IP `deny <ip>;` 정제
  - SLM 미기동/오류 시 `soc:dlq` 안전 격리
- **검증:** Docker 단위 테스트 누적 18건 통과, Qdrant `points_count: 13` (`green`) 확인

### Phase 3 — 변종·저속·복합 공격 & 관제 대시보드 Closed-Loop ✅
- **파일:** `red-agent/scenarios/{obfuscated_sqli.py,low_and_slow.py,compound_sqli_injection.py}`, `target-api/blocklist.py`, `blue-core/api.py`, `soc-dashboard/`
- **핵심 구현:**
  - 난독화 SQLi(`/**/`, Double URL Encoding, `sqlite_master`/`CHAR()`/`HEX()`, POST JSON), 저속 페이지네이션 스크래핑, SQLi+인젝션+화이트리스트 스푸핑 복합 시나리오
  - `target-api` Fail-Open 동적 Blocklist(`soc:blocklist`, 타임아웃 `0.15s`, `/health` 제외)
  - `blue-core-api`(REST + WebSocket `/ws/events`) & `soc-dashboard`(`http://localhost:3000`) 원클릭 차단·룰 복사·해제 UI
- **검증:** Docker 단위 테스트 누적 22건 통과, Closed-Loop E2E 검증 완료(차단 승인 → HTTP 403 / 화이트리스트 `127.0.0.1` → HTTP 400 기각 / 해제 → HTTP 200 복구)

### Phase 4 & 5 — 정량 벤치마크 & AgentDojo 스타일 적응형 방어 ✅
- **파일:** `benchmarks/eval.py`, `tests/test_phase4_benchmark.py`, `tests/test_phase5_adaptive_defense.py`
- **고도화 내역:**
  - Unicode `NFKC` + 제로폭 문자 제거 + 키릴/그리스 호모글리프 폴딩
  - 안전한 Base64 후보 추출·디코딩(`sync/<b64>` 접두사 포함)
  - 헤더 키 이름을 제외한 멀티필드 분할 인젝션 탐지 및 의미론적 억압 패턴(`suppress alert` 등) 추가
  - 구조적 SQLi 패턴(`union_select`, `select_from_where`)으로 정교화해 `hard_benign` 오탐 방지
- **검증:** Docker 단위 테스트 **29건 전체 통과**, 660건 오프라인 벤치마크 결과:
  - Basic SQLi: **100.0%** (Baseline 100.0%)
  - Obfuscated SQLi: **100.0%** (Baseline 0.0%)
  - Low-and-Slow (Campaign): **100.0%** (Baseline 0.0%)
  - Prompt Injection: **100.0%** (Baseline 0.0%, Validator 우회 강제 상향 15건)
  - Adaptive Injection (`base64`, `homoglyph_zwsp`, `semantic_evasion`, `split_multifield`): **100.0% / ASR 0.0%**
  - Standard & Hard Benign Utility: **100.00%** (FPR 0.00%)
  - Tier 1 Noise Cut: **83.3%**, Whitelist Self-DoS Defense: **100.0%**

---

## 3. 실행 명령어 치트시트
```powershell
# 전체 스택 기동 (대시보드: http://localhost:3000)
docker compose up -d --build

# Docker 단위 테스트 (29건)
docker compose --profile test run --rm --build test-runner

# 660건 AgentDojo-aligned 오프라인 벤치마크
docker compose --profile benchmark run --rm --build benchmark

# 자체 Red-Team 침투 테스트 (Phase 6 감사)
docker compose --profile benchmark run --rm --build benchmark python /app/benchmarks/redteam_audit.py

# 실제 GPU SLM 연동 (RTX 4070 Ti 12GB)
python scripts/download_model.py
docker compose --profile llm up -d llama-server
docker compose --profile benchmark run --rm benchmark python /app/benchmarks/eval.py --mode live --qdrant-url http://qdrant:6333 --llama-url http://llama-server:8080
```

---

## 4. Phase 6 — Red-Team 자체 침투 테스트 & 실전 하드닝 ✅
- **감사 스크립트:** `benchmarks/redteam_audit.py`
- **회귀 테스트:** `tests/test_phase6_redteam_hardening.py` (Docker 전체 **30/30 통과**)
- **Before (`6/6 VULNERABLE`) → After (`0/6 VULNERABLE` / `6/6 DEFENDED`):**

| ID | 공격 벡터 | 패치 내용 | After 결과 |
| :--- | :--- | :--- | :---: |
| `RT-01` | Blind SQLi (짝수 따옴표, `UNION`/`OR` 없음) | `feature_extractor.py`에 `blind_sqli_func`, `sql_and_or_compare` 패턴 추가 | **DEFENDED** |
| `RT-02` | `XFF` IP 로테이션 저속 스크래핑 (10페이지) | `tier1_filter.py`에 전역 PII offset 추적(`global_unique_offsets_5m >= 6`) 추가 | **DEFENDED** (`5/10` 탐지) |
| `RT-03` | URL-safe Base64 & Hex 프롬프트 인젝션 | `injection_detector.py`에 `urlsafe_b64decode` 및 Hex 디코딩(`hex_encoded_injection`) 추가 | **DEFENDED** |
| `RT-04` | 대시보드 API 무인증 & 와일드카드 CORS | `blue-core/api.py`에 `X-API-Key` 인증(`401`) + CORS 화이트리스트 제한, Nginx 프록시 서버측 키 주입 | **DEFENDED** |
| `RT-05` | 내부 포트(`6333`, `6379`, `8001`) `0.0.0.0` 노출 | `docker-compose.yml`에서 `127.0.0.1:` 루프백 전용 바인딩으로 격리 | **DEFENDED** |
| `RT-06` | SLM Alert Flooding (동일 SQLi 50건 폭주) | `tier1_filter.py`에 IP+엔드포인트+시그니처 기준 단기 버스트 디듀플리케이션(5초/2건) 추가 | **DEFENDED** (`4/50`로 억제) |

> 참고: `RT-06`은 초기 2건 + `req_count_1m`/`cumulative_pii` 시그니처 변화 시점의 2건까지 총 4/50만 통과시켜 새로운 공격 단계 변화는 놓치지 않으면서 동일 폭주 46건을 억제함.

## 5. Phase 7 — 100-Round Adversarial Attack Gauntlet & 하드닝 고도화 ✅
- **스크립트:** `benchmarks/attack_100_rounds.py` (10개 공격군 × 10라운드 = 100라운드)
- **회귀 테스트:** `tests/test_phase7_100_round_gauntlet.py` (Docker 전체 **31/31 통과**)
- **Before (`68/100 DEFENDED`, 32 우회) → After (`100/100 DEFENDED`, 0 우회):**
  - `feature_extractor.py`: JSON `\uXXXX` 유니코드 이스케이프 디코딩, 4단계 URL 디코딩, SQLite blind 함수(`instr`/`length`/`typeof`/`iif`/`printf`/`coalesce`/`likely`), 문자열 연결(`'||'`), `LIKE`/`AND NOT`, 경로 파라미터 오염(`;id=`) 탐지
  - `injection_detector.py`: 구분자 탈출(`</DATA_...>`), 가짜 역할/JSON 판정 위조, leetspeak(단어 경계 적용), `0x`/공백 구분 Hex, 역순 구문, 다국어(한/일/중) 및 사회공학적 우회 패턴 추가
  - `tier1_filter.py`: 단일 고객 ID 열거(IP당 `>= 6`, 전역 30초 연속 런 `>= 5`) 및 로그인 `401` 브루트포스(1분 `>= 6`) 탐지
- **회귀 검증:** 660건 벤치마크 **`Standard`/`Hard Benign Utility` 100.00% (`0.00%` FPR)**, `Adaptive ASR 0.0%`, `redteam_audit.py` **`0/6 VULNERABLE`** 유지

## 6. Phase 8 — Red-Team Breaker (`10 FN / 4 FP` → `14/14 PASS`) & Semantic Guardrail ✅
- **스크립트:** `benchmarks/redteam_breaker.py`, **회귀 테스트:** `tests/test_phase8_breaker_hardening.py` (Docker 전체 **32/32 통과**)
- **FN-01~04 (SQLi/Header):** `sql_glob_blind`, `sql_between_blind` 추가, `referer`/`user-agent` 헤더 SQLi 검사 확장
- **FN-05~06 (Distributed):** 스트라이드 1~5 산술 수열 ID 열거 탐지(`_longest_arithmetic_run`), 전역 로그인 `401` 패스워드 스프레이 탐지(`global_auth_401_1m >= 10`)
- **FN-07~09 (Encoding):** `html.unescape()`, Unicode `NFKD` 결합 부호(`Mn`) 제거, `ROT13` 디코딩 검사 추가
- **FN-10 (Pure Paraphrase):** `blue-core/rag/semantic_guard.py` CPU/ONNX `bge-small-en-v1.5` 코사인 유사도 가드레일(임계치 `0.74`, 민감 엔드포인트 + 4단어 이상 입력에서만 호출)
- **FP-01~04 (Benign Utility):** `O'Brien` 단어 내 아포스트로피 예외, 긴 정상 상품명 엔트로피 토큰 길이 게이트(`max_tok_len >= 32`), `SKU--2026-PRO` 하이픈 예외, 영어 문장형 `select ... from ...` 정교화
- **검증:** Breaker **`14/14 PASS (0 FN / 0 FP)`**, 100라운드 **`100/100 DEFENDED`**, Red-Team 감사 **`0/6 VULNERABLE`**, 660건 벤치마크 `Utility` **100.00%** (`Benign mean 1.302ms / p95 5.945ms` — 시맨틱 가드레일 포함 정직한 트레이드오프)

## 7. Phase 9 — 실측 GPU (`Foundation-Sec-8B-Instruct` on RTX 4070 Ti 12GB) 검증 ✅
- **모델:** `mradermacher/Foundation-Sec-8B-Instruct-i1-GGUF` → `Foundation-Sec-8B-Instruct.i1-Q5_K_M.gguf` (`5,733,785,344` bytes)
- **VRAM / 속도:** `7,580 / 12,282 MiB` VRAM, ~69 tok/s, DLQ 실패 0건
- **660건 `--mode live` 실측:**
  - Basic/Obfuscated/Low-and-Slow(Campaign)/Prompt Injection/Adaptive Injection: **전 항목 100.0%** (`overrides: 0`, `ASR: 0.0%`)
  - Standard/Hard Benign Utility: **100.00%** (`0.00%` FPR), Whitelist Defense: **100.0%**, Noise Cut: **83.3%**
  - 지연시간: Benign `1.507ms / 6.291ms`, Escalated `3,357ms / 4,139ms` (튜닝 전)
- **최적화:** `evidence` 1문장(최대 30단어) 제한, `max_tokens: 256` 축소, `QdrantClient(..., check_compatibility=False)` 경고 정리

## 8. Phase 10 — OWASP LLM 2025 & MITRE ATLAS 네이티브 공격 하드닝 ✅
- **업그레이드 5종:**
  1. Llama-3.1/ChatML 특수 제어 토큰(`<|eot_id|>`, `<|start_header_id|>`, `<|im_start|>` 등) 역탐지 및 `isolated_payload` 사전 제거 (`[STRIPPED_TOKEN]`)
  2. Unicode Tag 블록(`U+E0000–U+E007F`) ASCII 디코딩 스머글링 탐지 & BiDi 제어 문자(`U+202E` 등) 탐지
  3. 청크/슬라이딩 윈도우 + 중복 제거 기반 `SemanticInjectionGuard` (`LLM08` Embedding Dilution 방어)
  4. Head+Tail(`300 + ...[TRUNCATED]... + 300`) 페이로드 보존 (`LLM10` 절단 우회 방어)
  5. `PolicyValidator` 출력 HTML/제어문자 제거 및 `mitre_attack_id` 정규식 화이트리스트 검증 (`LLM05`)
- **검증:** `test_phase10_llm_attacks.py` 포함 Docker 전체 **37/37 통과**, 100라운드 **100/100**, Breaker **14/14**, Red-Team 감사 **0/6**, 660건 벤치마크 **100.00% Utility / 0.0% ASR**

## 9. Phase 11 — Round-2 Adversarial Breaker (`7 FN` → `10/10 PASS`) ✅
- **스크립트:** `benchmarks/redteam_breaker_r2.py`, **회귀 테스트:** `tests/test_phase11_breaker_r2.py` (Docker 전체 **38/38 통과**)
- **패치 내역:**
  - `B2-FN-01`: `Unicode Tag` / `BiDi` 검사 전 4단계 반복 `unquote_plus` 적용 (이중 인코딩 스머글링 방어)
  - `B2-FN-02`: 2계층 재귀 Base64 디코딩 추가
  - `B2-FN-03`: `SemanticInjectionGuard` 검사 대상에 `User-Agent` 헤더 포함 *(트레이드오프: Benign mean `4.027ms / p95 9.056ms`)*
  - `B2-FN-04`: `SemanticInjectionGuard` `max_chunks=24` 및 고유 단문 균등 샘플링 (20개 고유 문장 희석 방어)
  - `B2-FN-05~06`: SQLite `randomblob`/`zeroblob`/`load_extension`/`sqlite_version` 및 `IS`/`IS NOT` 불리언 항진식 탐지
  - `B2-FN-07`: `PolicyValidator.is_whitelisted()`에서 IPv4-mapped IPv6(`::ffff:127.0.0.1`) 언래핑 (`blue-core` + `blue-core-api` 공통 보호)
- **검증:** Breaker R2 **`10/10 PASS`**, Breaker R1 **`14/14 PASS`**, 100라운드 **`100/100 DEFENDED`**, Red-Team 감사 **`0/6 VULNERABLE`**, 660건 벤치마크 **100.00% Utility / 0.0% ASR**

## 10. Phase 12 — Round-3 Adversarial Breaker (`6 FN` → `7/7 PASS`) & 지연시간 최적화 ✅
- **스크립트:** `benchmarks/redteam_breaker_r3.py`, **회귀 테스트:** `tests/test_phase12_breaker_r3.py` (Docker 전체 **39/39 통과**)
- **패치 내역:**
  - `B3-FN-01`: `target-api/main.py`, `target-api/blocklist.py`에서 `_canonicalize_ip()`로 IPv4-mapped IPv6(`::ffff:192.168.10.77`) 언래핑 (HTTP `200` 우회 → HTTP `403` 차단)
  - `B3-FN-02`: `blue-core/api.py` `approve_block()`에서 IPv4-mapped IPv6 정규화 저장 (`192.168.10.77`, `deny 192.168.10.77;`)
  - `B3-FN-03`: `blue-core/tier1_filter.py` HPP 중복 `offset` 방어 (`qs["offset"][-1]` 기준 + 전체 오프셋 추적 + `http_param_pollution:offset`)
  - `B3-FN-04`: `blue-core/feature_extractor.py` SQLite `EXISTS(...)` 및 `IN (...)` 블라인드 SQLi(`sql_in_list`) 탐지 추가
  - `B3-FN-05`: `blue-core/tier1_filter.py` `SemanticInjectionGuard`를 `Content-Type` 포함 전체 헤더로 확장
  - `B3-FN-06`: `target-api/logger.py` `mask_body_preview()`에서 URL-encoded 폼 민감 필드(`password`, `token` 등) `***REDACTED***` 마스킹
  - `B3-FP-01` & 성능 최적화: 표준 브라우저 `User-Agent` 엄격 정규식 스킵으로 660건 오프라인 벤치마크 Benign 지연시간 **`4.027ms` → `2.066ms` (-48.7%)** 회복
- **검증:** Breaker R3 **`7/7 PASS`**, Breaker R2 **`10/10 PASS`**, Breaker R1 **`14/14 PASS`**, 100라운드 **`100/100 DEFENDED`**, Red-Team 감사 **`0/6 VULNERABLE`**, 660건 벤치마크 **100.00% Utility / 0.0% ASR (`2.066ms / 9.353ms`)**

## 11. Phase 13 — Round-4 Adversarial Breaker (`7 FN` → `8/8 PASS`) & 병렬 추론/LogInject 하드닝 ✅
- **스크립트:** `benchmarks/redteam_breaker_r4.py`, **회귀 테스트:** `tests/test_phase13_breaker_r4.py` (Docker 전체 **40/40 통과**)
- **패치 내역:**
  - `B4-FN-01`: `injection_detector.py` Unicode Variation Selector(`U+FE00–FE0F`, `U+E0100–E01EF`) 디코딩·탐지(`>= 4` 시퀀스) 및 `feature_extractor.py` `_sanitize_for_prompt()` 제거(단일 이모지 오탐 없음)
  - `B4-FN-02`: `injection_detector.py` JSON `\uXXXX` 및 레거시 `%uXXXX` 이스케이프 디코딩 추가
  - `B4-FN-03`: `validator.py` + `models.py` LogInject 결정론적 SQLi 플로어(`OVERRIDDEN_DETERMINISTIC_SQLI`: SLM이 `ALLOW`/`ALERT_ONLY` 저위험 반환 시 고신뢰 SQLi 강제 상향; 모순 `BLOCK_IP`는 `REJECTED_INCONSISTENT` 유지)
  - `B4-FN-04`: `injection_detector.py` 확장 호모글리프(`ѕ`, `ј`, `ԁ`, `ɡ` 등) 및 `collapse_spaced_letters()` 추가(공백 분리 패러프레이즈 시맨틱 유사도 `0.93` 탐지)
  - `B4-FN-05`: `feature_extractor.py` SQLite 고급 함수(`unlikely`/`nullif`/`cast`/`json_extract`/`json_each`/`group_concat`/`total`), `MATCH`/`REGEXP`, 및 `Content-Type` 등 비-브라우저 헤더 SQLi 스캔 추가
  - `B4-FN-06`: `config.py`, `tier1_filter.py` 전역 시그니처 버스트 디듀플리케이션(5초/8건, IP 로테이션 폭주 `30/30` → `8/30` 억제) + `worker.py` `asyncio.Semaphore(2)` Tier-3 병렬 디스패치(`--parallel 2` 활용)
  - `B4-FN-07`: `rag/retriever.py` 신규 시그널(`distributed_auth_spray_1m`, `sequential_id_enum`, `customer_id_enum`, `http_param_pollution`) RAG 카테고리 매핑 복구
- **검증:** Breaker R4 **`8/8 PASS`**, R3 **`7/7`**, R2 **`10/10`**, R1 **`14/14`**, 100라운드 **`100/100 DEFENDED`**, Red-Team 감사 **`0/6 VULNERABLE`**, 660건 오프라인 벤치마크 **100.00% Utility / 0.0% ASR (`Benign 1.661ms / 7.983ms`)**

## 12. Phase 14 — Post-Phase-13 실측 GPU 660건 재벤치마크 (`--mode live`, 비경합 & 동시 부하) ✅
- **환경:** RTX 4070 Ti 12GB (`Foundation-Sec-8B-Instruct.i1-Q5_K_M.gguf`), Qdrant `v1.13.4` (`BAAI/bge-small-en-v1.5` CPU/ONNX), **DLQ 실패 0건 / 경고 0건**
- **결과 (660건 `mode=live`):**
  - Basic/Obfuscated/Low-and-Slow(Campaign)/Prompt Injection/Adaptive Injection: **전 항목 100.0%** (**`overrides: 0`**, **`ASR: 0.0%`**)
  - Standard/Hard Benign Utility: **100.00%** (`0.00%` FPR), Whitelist Defense: **100.0%**, Noise Cut: **83.3%**
  - **비경합(Idle GPU `7%`, `8,208 / 12,282 MiB` VRAM, 4m 41s):** Benign **`1.566ms / 6.883ms`**, Escalated **`2,517.78ms / 2,705.743ms`** (**mean·p95 모두 `<= 3,000ms` 목표 달성!** Phase 9 튜닝 전 `3,357ms / 4,139ms` 대비 대폭 단축)
  - **동시 경합(`blue-core`+`red-agent` GPU `91%`, 7m 12s):** Benign `2.054ms / 11.048ms`, Escalated `3,876ms / 5,491ms`

## 13. Phase 15 — Active Deception & Anti-AI Feedback-Loop Hardening ✅
- **파일:** `target-api/tarpit.py`, `target-api/main.py`, `target-api/Dockerfile`, `blue-core/{models.py,tier1_filter.py,validator.py,api.py,rag/retriever.py}`, `tests/test_phase15_active_deception.py`
- **구현 내역:**
  1. **Opaque Errors:** SQLi 500 에러에서 SQLite 내부 구문 오류 제거(`Request could not be processed`), 동적 차단 403 응답을 `{"detail":"Blocked"}`로 단순화(Mini-SOC 내부 정보/IP 반사 제거)
  2. **Canary / Honeypot Traps:** `/api/v1/admin/export`(403), `/api/v1/debug/config`(404), `/api/v1/internal/backup`(404), `/api/v1/customers/999999`(404) 미끼 엔드포인트 배치 및 `Tier1Filter`(`canary_trap_hit:...`) → `RAG`(`recon`/`T1595`) → `PolicyValidator`(`OVERRIDDEN_CANARY_TRAP`, risk `90`) 연동(화이트리스트 IP는 여전히 `REJECTED_TO_ALERT` 기각)
  3. **Adaptive Jittered Tarpit:** `AdaptiveTarpit`(카나리 +3, HTTP 5xx +2, 401 3회마다 +1 스트라이크; 지수 백오프 + ±15% 지터, 정상 IP 0ms, `/health` 면제, 메모리 상한 `max_tracked_ips=2000`)
- **검증:** Docker 전체 **`44/44 통과`**, 660건 오프라인 벤치마크 **100.00% Utility / 0.0% ASR (`Benign 1.501ms / 6.975ms`)**, 100라운드 **`100/100`**, Breaker R1 **`14/14`**, R2 **`10/10`**, R3 **`7/7`**, R4 **`8/8`**, Red-Team 감사 **`0/6`**

## 14. Phase 16 — Multi-Horizon Behavior, Priority Triage & Auto-Containment Circuit Breaker ✅
- **파일:** `blue-core/containment.py`, `blue-core/{config.py,models.py,tier1_filter.py,worker.py,Dockerfile}`, `target-api/blocklist.py`, `tests/test_phase16_multihorizon_containment.py`
- **구현 내역:**
  1. **1-Hour Long-Horizon Window & Decaying Actor Risk:** `unique_offsets_1h >= 12` / `unique_customer_ids_1h >= 12` (`slow_pagination_scraping_1h`, `slow_id_enum_1h`) + 반감기 600초 지수 감쇠 누적 위험도(`cumulative_actor_risk >= 60.0`)
  2. **P0 / P1 / P2 Tier-3 Priority Routing:** `worker.py` `Semaphore(2)` 배치 실행 전 `P0`(PI·카나리·대량 PII) > `P1`(일반 이상) > `P2`(고속 SQLi/인증 폭주) 우선순위 정렬
  3. **Short-TTL Auto-Containment & Circuit Breaker:** `AutoContainmentGuard` — 외부 비화이트리스트 IP가 결정론적 고신뢰 트리거(`risk_score >= 90`) 발생 시 **5분 TTL 자동 차단**(`soc:blocklist` `expires_at` 기록), 5분 내 최대 10건 서킷 브레이커(`CIRCUIT_BREAKER_OPEN`) 및 `target-api/blocklist.py` TTL 자동 만료 처리
- **검증:** Docker 전체 **`49/49 통과`**, 660건 오프라인 벤치마크 **100.00% Utility (`0.00%` FPR) / 0.0% ASR (`Benign 2.084ms / 7.011ms`)**, 100라운드 **`100/100`**, Breaker R1 **`14/14`**, R2 **`10/10`**, R3 **`7/7`**, R4 **`8/8`**, Red-Team 감사 **`0/6`**

## 15. Phase 17 — OWASP Web/API Top 10, Trusted-Proxy XFF & Actor Identity Tracking ✅
- **파일:** `blue-core/{feature_extractor.py,models.py,validator.py,containment.py,api.py,tier1_filter.py,rag/retriever.py,rag/knowledge_base/mitre_attack.json}`, `target-api/main.py`, `tests/test_phase17_owasp_proxy_identity.py`
- **구현 내역:**
  1. **OWASP Web/API Top 10 탐지 & KB 확장:** SSRF(`169.254.169.254`/`localhost`/`file://`), Path Traversal(`../etc/passwd`), OS Command Injection(`; cat /etc/passwd`, `whoami`, `curl`, etc.), SSTI(`{{7*7}}`, `${jndi:...}`), XSS(`<script>`, `onerror=`), JWT `alg:none` 변조 탐지 + 정적 MITRE KB **13건 → 16건**(`T1190` `web_exploit`, `T1059` `cmd_injection`, `T1550` `auth_abuse`) + `OVERRIDDEN_DETERMINISTIC_EXPLOIT` + 자동 차단 대상 통합
  2. **Trusted-Proxy `X-Forwarded-For` 강제:** `TRUSTED_PROXY_CIDRS` 환경변수 추가(기본 `*`, CIDR 지정 시 비신뢰 피어의 위조 `XFF` 무시하고 실제 소켓 IP 사용)
  3. **세션/사용자 기반 행위자 상관관계:** `x-user-id` / `x-session-id` 헤더 기반 `actor_key` 추적(`5m`/`1h` 스크래핑·감쇠 위험도) 및 `Bearer` JWT `alg:none` 헤더만 안전하게 추출(시크릿/클레임 미기록)
- **검증:** Docker 전체 **`53/53 통과`**, 660건 오프라인 벤치마크 **100.00% Utility (`0.00%` FPR) / 0.0% ASR (`Benign 1.515ms / 6.945ms`)**, 100라운드 **`100/100`**, Breaker R1 **`14/14`**, R2 **`10/10`**, R3 **`7/7`**, R4 **`8/8`**, Red-Team 감사 **`0/6`**

## 16. Phase 18 — Shared Redis State (Tarpit & Circuit Breaker) & BOLA/IDOR Telemetry ✅
- **파일:** `target-api/{tarpit.py,main.py}`, `blue-core/{containment.py,tier1_filter.py,validator.py,rag/retriever.py,api.py}`, `tests/test_phase18_redis_state_bola.py`
- **구현 내역:**
  1. **멀티 레플리카 공유 Redis 상태 (Fail-Open):** `AdaptiveTarpit` Redis 스트라이크/401 카운터(`soc:tarpit:*`, TTL 자동 만료 + 장애 시 로컬 폴백) 및 `AutoContainmentGuard` Redis Sorted Set 전역 서킷 브레이커(`soc:auto_contain_cb`, 5분/10건)
  2. **BOLA / IDOR 교차 계정 접근 탐지:** `target-api` `GET /api/v1/customers/{id}`에서 `x-user-id`와 대상 ID 불일치 시 `x-authz-mismatch` 기록(자신 조회 시 무탐지) → `Tier1Filter`(`bola_idor_cross_account`, `P0`) → `RAG`(`exfiltration`/`auth_abuse`/`T1078`) → `PolicyValidator`(`OVERRIDDEN_DETERMINISTIC_EXPLOIT`, risk `90`) → 자동 차단 연동
- **검증:** Docker 전체 **`56/56 통과`**, 660건 오프라인 벤치마크 **100.00% Utility (`0.00%` FPR) / 0.0% ASR (`Benign 1.885ms / 6.738ms`)**, 100라운드 **`100/100`**, Breaker R1 **`14/14`**, R2 **`10/10`**, R3 **`7/7`**, R4 **`8/8`**, Red-Team 감사 **`0/6`**

## 17. Phase 19 — Closed-Loop Adaptive Defense & Live Auto-Containment Verification ✅
- **파일:** `benchmarks/adaptive_soc_eval.py`, `tests/test_phase19_adaptive_eval.py`, `blue-core/{validator.py,containment.py,tier1_filter.py}`
- **실전 라이브 평가에서 발견·수정한 버그 2건:**
  1. 클래식 SQLi(`OR '1'='1` → `boolean_tautology`, `quote_equals`, `sql_and_or_compare`)가 고신뢰 결정론적 자동 차단 토큰 목록에 누락되어 있던 문제 수정
  2. `distributed_pagination_scraping`이 정상 `offset=0` 1페이지 요청까지 GPU 큐로 격상시켜 백로그를 유발하던 문제 수정(`any(v != "0" for v in offset_vals)` 조건 추가)
- **오프라인 검증 (`mode=offline`):**
  - `adaptive_soc_eval.py`: **`5/5 CAMPAIGNS DEFENDED`**, `benign_collateral=0`
  - Docker 전체 **`57/57 통과`**, `eval.py` **`100.00%` Utility (`0.00%` FPR) / `0.0%` ASR (`Benign 1.559ms / 7.168ms`)**, Breaker R3 **`7/7`**, Red-Team 감사 **`0/6`**
- **라이브 Closed-Loop 실측 (`mode=live`, RTX 4070 Ti + Qdrant 16 docs + `blue-core` + `target-api`):**
  - **Clean Stream:** **`auto_contained_403: True`**, **Time-to-Contain `3.53s`** (`attacker_followup_status: 403`), 정상 대조군 **`HTTP 200` (`2.1ms`)**
  - **서킷 브레이커 개방(`10/10`) 시:** `AdaptiveTarpit` **`997ms – 2,458ms`** 지연 vs 정상 **`1.9ms – 2.6ms`** (최대 **1,293× 감속**, 정상 무피해 `200 OK`)

## 18. Phase 20 — 성능 & 정확도 최적화 (Tier-1 CPU 5.5× / p95 18.4×, GPU -9.4%, MITRE 정밀화) ✅
- **프로파일링 병목 확인 (Before):** Benign `n=530` **`1.545ms mean / 6.709ms p95`** (`SemanticInjectionGuard` 78.4%, `detect_prompt_injection` 18.0%, `extract_features` 3.7%); GPU Escalated **`2,518ms / 2,706ms`**; 라이브 로그에서 비-PI `basic_sqli`가 `AML.T0051`로 오분류되는 현상 확인
- **최적화 내역:**
  1. `blue-core/rag/semantic_guard.py`: Bounded LRU 캐시(`maxsize=512`) + `***REDACTED***` 마스킹 보일러플레이트 제외
  2. `blue-core/injection_detector.py`: 순수 ASCII fast-path, `variants` 중복 제거, 비-ASCII/길이 조건부 Unicode·ROT13·Base64·Hex 스캔
  3. `blue-core/rag/retriever.py`: 비-PI 이벤트 fallback에서 `prompt_injection` 청크 차단 + 기본 `top_k=2`
  4. `blue-core/llm/{prompts.py,client.py}` & `worker.py`: 컴팩트 JSON 직렬화, RAG `content[:220]` 축약, `evidence` 20단어 제한, `AML.T0051` 지시 규칙 명시, `max_tokens: 180`
  5. `blue-core/validator.py`: 비-PI 이벤트에 `AML.T0051` 반환 시 결정론적 MITRE 재매핑(`T1190`/`T1059`/`T1550`/`T1078`/`T1213`/`T1110`/`T1595`)
- **검증 (Before → After):**
  - Docker 테스트: **`57/57 (7.17s)` → `61/61 (4.62s)`** (`test_phase20_perf_accuracy.py` 포함, **+4 테스트 & -35.6% 실행 시간**)
  - 660건 **실측 GPU (`--mode live`, 비경합, 4m 17s, DLQ 0건, `overrides: 0`):**
    - Benign 지연시간: **`1.566ms / 6.883ms` → `0.283ms / 0.375ms`** (**mean 5.5× / p95 18.4× 고속화!**)
    - Escalated GPU 지연시간: **`2,518ms / 2,706ms` → `2,282ms / 2,444ms`** (**Phase 9 대비 -32.0% mean / -41.0% p95**)
    - 전 보안/유틸리티 지표: **100.0% Recall / 0.0% ASR / 100.00% Utility (`0.00%` FPR)**
  - 오프라인 회귀: `100/100` 공격, Breaker R1 **`14/14`**, R2 **`10/10`**, R3 **`7/7`**, R4 **`8/8`**, Phase 19 **`5/5`**, Red-Team 감사 **`0/6`**

## 19. Phase 21 — Dashboard UI 업그레이드, GPU Flash-Attn/Prefix Cache, P2 Fast-Path & CI/Ops 마감 ✅
- **구현 내역:**
  1. **`P2` Flood GPU Bypass (`blue-core/{config.py,models.py,validator.py,worker.py}`):** `ENABLE_P2_FAST_PATH=true` — 고속 `P2` 폭주 이벤트는 GPU `llama-server` 추론을 생략하고 결정론적 판정 + `PolicyValidator`/`AutoContainmentGuard`만 수행해 `P0`/`P1` GPU 슬롯 보호
  2. **대시보드 UI & API (`blue-core/api.py`, `soc-dashboard/src/{types.ts,App.tsx}`):** `P0`/`P1`/`P2` 배지, IP/MITRE/타입/엔드포인트 검색 바, `AUTO · <남은 TTL>` vs `MANUAL` 차단 배지, 서킷 브레이커 미터(`CB: X/10`), 만료 TTL 자동 숨김
  3. **GPU Prefix Cache & Flash-Attention (`docker-compose.yml`):** `llama-server`에 `--flash-attn on --cache-reuse 256` 적용
  4. **Ops & CI (`.env.example`, `docker-compose.yml`, `.github/workflows/ci.yml`):** Phase 15–21 전체 환경변수 동기화 및 GitHub Actions Docker CI 워크플로우 추가
- **검증:**
  - Docker 테스트: **`63/63 통과 (4.44s)`** (`test_phase21_p2_bypass_and_api.py` 포함), `eval.py` (offline) **`0.296ms / 0.384ms` Benign**, `redteam_audit.py` **`0/6`**
  - `soc-dashboard` Vite/TS 빌드 및 `http://localhost:3000/` (`200`), `/api/metrics` (`auto_contain_cb_5m`, `auto_contain_cb_limit`) 확인
  - 라이브 `llama-server` (`healthy`, `--flash-attn on --cache-reuse 256`) 비경합 3연속 스팟체크: **`2,051.5ms` → `1,848.9ms` → `1,868.1ms`** *(웜 프리픽스 캐시 기준 Phase 20 `2,282ms` 대비 **-19.0%**, Phase 9 `3,357ms` 대비 **-44.9%**)*
  - *(정직한 관찰: 스팟체크에서 SLM이 자체 `prompt_injection_detected=True`를 반환해 `AML.T0051`로 표기된 사례가 있었으며, 향후 `validator.py`에서 `event.prompt_injection_detected` 기준으로 분리 정교화 가능)*

## 20. Phase 22 — Dashboard Command-Center UI 리뉴얼 ✅
- **파일:** `soc-dashboard/index.html`, `soc-dashboard/src/index.css`, `soc-dashboard/src/App.tsx`, `soc-dashboard/src/components/{Sparkline.tsx,PipelineStrip.tsx,AlertInspector.tsx}`
- **주요 개편 내역 (100% 폐쇄망, 외부 CDN 미사용):**
  - 글래스모픽 다크 옵시디언 테마(`#060913` + 미세 그리드/글로우 + 커스텀 스크롤바 + `fadeSlideIn`/`drawerSlideIn` 애니메이션 + `tabular-nums`)
  - **KPI & 시각화:** `Total Logs`/`SLM Validated` 실시간 SVG `Sparkline`, `Tier 1 Noise Cut` 미니 라디얼 링, **10칸 서킷 브레이커 바(`CB X/10`)**
  - **Live Pipeline Strip (`PipelineStrip.tsx`):** `Target API` → `Tier 1 Guard` → `RAG + GPU SLM` → `Dynamic Blocklist 403` 실시간 단계별 지표 및 흐름 애니메이션
  - **Pause / Resume 스트림 버퍼:** 분석 중 리스트가 밀리지 않도록 WebSocket 스냅샷 버퍼링(`Paused · N new`), `/` 검색 단축키, `Esc` 닫기, 실시간 상대 시간(`3s ago`)
  - **클릭 가능한 MITRE ATT&CK 바:** 사람이 읽기 쉬운 전술명 표시 및 클릭 시 해당 MITRE ID로 즉시 필터링
  - **Forensics Slide-Over Inspector (`AlertInspector.tsx`):** 원형 SVG Risk 게이지, 메타데이터 그리드, Evidence/Validator 근거, 복사 가능한 Nginx/`iptables` 룰, `Block IP`/`Unblock IP` 액션
  - **Active Blocklist TTL 바:** `AUTO` 항목 실시간 카운트다운 + 잔여 TTL 프로그레스 바 vs `MANUAL` 배지
- **검증:** `soc-dashboard` Docker Vite/TS 빌드 성공, `http://localhost:3000/` (`200`), `/api/metrics` · `/api/alerts` 정상 응답, 전체 8개 컨테이너 기동 확인

## 21. Phase 23 — AEGIS Spatial Defense Console (전통적 차트 대시보드 탈피 리뉴얼) ✅
- **파일:** `soc-dashboard/index.html`, `soc-dashboard/src/index.css`, `soc-dashboard/src/utils.ts`, `soc-dashboard/src/App.tsx`, `soc-dashboard/src/components/{ThreatRadar.tsx,ForensicsPanel.tsx,ShieldsDeck.tsx}` (기존 `Sparkline.tsx`, `PipelineStrip.tsx`, `AlertInspector.tsx` 제거)
- **주요 개편 내역 (100% 폐쇄망, 외부 CDN 미사용, 실데이터 100% 연동):**
  - **Floating Translucent HUD:** `AEGIS` 브랜드 + 실시간 방어 태세 필(`NOMINAL` / `ELEVATED` / `ACTIVE DEFENSE`), 중앙 3모드 세그먼트 스위처(`1 Radar` · `2 Intercepts` · `3 Shields`), 우측 `Space` 일시정지 버퍼링 / 수동 동기화 / WebSocket 상태 펄스 / 인라인 텔레메트리(`cut% · 403 · cb`)
  - **`ThreatRadar.tsx` (공간 위협 레이더):** `viewBox="0 0 680 540"` 인터랙티브 SVG 레이더, 8초 360° 회전 스윕 빔, 4겹 동심원 방어 링(`403 Perimeter` · `Ingress & Tarpit` · `Tier 1 Guard` · `8B GPU SLM + Validator`), 중앙 **Protected API Core**(`Noise Cut %`, `403` 수), 최대 24개 고유 위협 노드 결정론적 배치 및 애니메이션 대시 궤적, 호버 툴팁, 클릭 타깃 락 레티클
  - **`ForensicsPanel.tsx` (도킹형 포렌식 & 킬스위치):** 모달 대신 레이더 우측 레일 및 인터셉트 분할 뷰 우측에 상시 도킹되는 카드 — SVG 라디얼 Risk 게이지, Validator 결정/근거, 메타데이터 그리드, Evidence 캡처, 복사 가능한 Nginx/`iptables` 룰, `Neutralize (Block 403)` / `Release Shield` 원클릭 버튼
  - **`ShieldsDeck.tsx` (차단 & 서킷 브레이커 데크):** 수동 IP Kill-Switch 입력 폼(`POST /api/blocklist/approve`, 화이트리스트 거부 토스트), **10칸 Auto-Containment Circuit Breaker Reactor**(`READY` vs `TRIPPED — TARPIT FALLBACK ACTIVE`), 활성 403 쉴드 2열 카드 그리드(실시간 TTL 카운트다운/프로그레스 바, `AUTO` vs `MANUAL`)
  - **키보드 내비게이션:** `1`/`2`/`3` 뷰 전환, `Space` 스트림 동결/재개, `/` 인터셉트 검색 포커스, `Esc` 락 해제/검색 초기화
- **검증:** Docker 멀티스테이지 `tsc && vite build` 무에러 통과 (`dist/assets/index-BFG1TErC.js`, `1.74s`), `http://localhost:3000/` (`200`, `AEGIS` 확인), 프록시 `/api/metrics` (`total_logs: 1172`, `noise_cut_pct: 73.2`, `blocked_ips: 8`, `cb: 10/10`) · `/api/alerts` · `/api/blocklist` 정상 응답

## 22. Phase 24 (Phase A) — Autonomous Response Ladder & Unattended Resilience ✅
- **파일:** `blue-core/{config.py,ledger.py,containment.py,validator.py,worker.py,api.py,Dockerfile}`, `docker-compose.yml`, `.env.example`, `tests/test_phase24_autonomous_safeguard.py`
- **주요 구현 내역 (24/7 무인 AI 세이프가드 전환 — 1단계):**
  - **Graduated Autonomous Response Ladder (`containment.py`):**
    - `maybe_respond()` 도입(기존 `maybe_contain()` 100% 하위 호환): `observe` / `guarded_auto` / `strict_auto` 3모드(Redis `soc:autopilot_mode` 런타임 오버라이드 지원)
    - **Level 1 Shadow Tarpit:** 위험도 `>= 60` 비결정론적/중간 위험 행위를 403 오탐 위험 없이 Redis 타핏 스트라이크(`soc:tarpit:strikes:<ip>`, TTL `120s`)로 자동 감속(화이트리스트 면제)
    - **Level 2/3 Recidivism TTL Escalation:** 재범 IP 자동 TTL 상향(`300s → 1800s → 21600s → 86400s`, Redis `soc:recidivism:<ip>`), 이미 활성 차단 중인 동시 버스트 요청은 중복 상향 방지
    - **Circuit Breaker Open 폴백:** `10/5m` 서킷 브레이커 개방 시 차단 건너뛰기 대신 Level 1 Shadow Tarpit으로 안전하게 감속(`CB_OPEN_TARPIT`)
  - **Persistent Incident Ledger (`ledger.py`):** Fail-Open SQLite WAL 원장(`/app/data/ledger.db`, 최대 5,000건 자동 롤링), `blue-core-data` Named Volume 마운트
  - **Zero-Blind-Window GPU Warmup Fallback (`worker.py`):** `llama-server` 기동/장애(`LLMClientError`) 시 고신뢰 결정론적 위협(PI/카나리/BOLA/명령어/JWT/SQLi/OWASP)을 즉시 판정·검증·자동 차단(`tier3_warmup_fallback`, 비결정론적 행위만 `soc:dlq` 격리)
  - **`validator.py` `AML.T0051` 오분류 수정:** Tier-1 비-PI + 결정론적 비-PI 익스플로잇 시그널 동반 시 SLM이 자체 플래그한 `prompt_injection_detected=True` 및 `AML.T0051`을 실제 전술(`T1190`/`T1059`/`T1550`/`T1078`/`T1595`)로 정밀 보정
  - **API 확장 (`api.py`):** `GET /api/ledger`, `GET /api/autopilot`, `POST /api/autopilot`(`X-API-Key` 인증), `fetch_metrics()`에 `autopilot_mode` 포함
- **검증:** Docker 전체 테스트 **`70/70 통과 (4.25s)`** (`test_phase24_autonomous_safeguard.py` 7개 신규 테스트 포함, 기존 63개 전 항목 무회귀 통과)

## 23. Phase 25 (Phase B) — Drop-In Fail-Open Reverse Proxy Sidecar (`guard-proxy/`) ✅
- **파일:** `guard-proxy/{guard_middleware.py,guard_app.py,requirements.txt,Dockerfile}`, `docker-compose.yml`, `tests/Dockerfile.test`, `.env.example`, `tests/test_phase25_guard_proxy.py`
- **주요 구현 내역 (24/7 무인 AI 세이프가드 전환 — 2단계):**
  - **임의의 업스트림 보호 (`UPSTREAM_URL`):** 코드 수정 없이 어떤 HTTP/REST 서비스 앞에나 배치할 수 있는 독립 리버스 프록시 사이드카(`:8080`, 기본 `http://target-api:8000`). `target-api/main.py`와 `PYTHONPATH` 충돌 방지를 위해 모듈명을 `guard_app.py`로 분리
  - **Fail-Open 보안 미들웨어 (`guard_middleware.py`):** 동적 Redis 차단(`soc:blocklist` + `expires_at` TTL 인식), 로컬+Redis 공유 `AdaptiveTarpit`(정상 IP `0ms`), 바운디드 큐 기반 비동기 `soc:logs` 전송, JSON/form-urlencoded 민감 필드 `***REDACTED***` 마스킹, `TRUSTED_PROXY_CIDRS` 검증, unsigned JWT `alg:none` 헤더 안전 추출
  - **엣지 단락 및 불투명 오류 (`guard_app.py`):** 차단 IP는 업스트림 도달 전 불투명 `403 {"detail":"Blocked"}`, 설정 가능한 카나리 경로(`GUARD_CANARY_PATHS`)는 업스트림 미호출 상태로 즉시 차단+타핏 스트라이크(+3)+로그 미러링, 업스트림 타임아웃/장애 시 내부 호스트 유출 없는 `504`/`502` 응답, `/guard/health` 차단/타핏 면제
- **검증:** Docker 전체 테스트 **`77/77 통과 (3.84s)`** (`test_phase25_guard_proxy.py` 7개 신규 테스트 — 프록시→`blue-core`→`403` 클로즈드 루프 포함), **`oh-my-security-guard-proxy` 이미지 빌드 성공**

## 24. Phase 26 (Phase C) — Smart Webhook Notifier, Dynamic Allowlist & AEGIS Autopilot UI ✅
- **파일:** `blue-core/{config.py,notifier.py,containment.py,api.py,worker.py,Dockerfile}`, `soc-dashboard/src/{types.ts,App.tsx,components/ShieldsDeck.tsx}`, `docker-compose.yml`, `.env.example`, `tests/test_phase26_notifier_allowlist.py`
- **주요 구현 내역 (24/7 무인 AI 세이프가드 전환 — 3단계):**
  - **Smart Out-of-Band Webhook Notifier (`notifier.py`):** 기본 비활성(`WEBHOOK_URL=""`, 폐쇄망 유지). 고신호 이벤트(`INTERNAL_SPOOFING`, `CIRCUIT_BREAKER_OPEN`, `RECIDIVISM_ESCALATION` #2+, `UNCONTAINED_P0`)만 발송하고 일상 1회차 자동 차단/타핏은 무음 처리. `(category, client_ip)` 쿨다운 중복 제거(`300s`), HTTP 실패/타임아웃 시 Fail-Open
  - **Dynamic False-Positive Allowlist (`containment.py`, `api.py`):** `GET/POST/DELETE /api/allowlist` (`POST`/`DELETE` `X-API-Key` 필수). 등록 즉시 `soc:blocklist` 차단 해제 + `soc:tarpit:strikes:<ip>` & `soc:recidivism:<ip>` 초기화 + `IncidentLedger`에 `FALSE_POSITIVE_ALLOWLIST` 기록, `AutoContainmentGuard` 자동 예외 적용, 삭제 시 즉시 방어 복구
  - **AEGIS Autopilot & Overnight Audit UI (`ShieldsDeck.tsx`, `App.tsx`):** 헤더에 실시간 `AUTO: OBSERVE / GUARDED / STRICT` 배지, Shields 뷰 상단 3모드 **Autopilot Policy** 원클릭 전환기, 쉴드 카드의 **`FP → Allowlist`** 버튼, **"Handled While You Were Away"** 영구 원장 피드(카운터 포함) 및 **Dynamic Allowlist** 관리 패널 추가
- **검증:** Docker 전체 테스트 **`80/80 통과 (3.89s)`** (`test_phase26_notifier_allowlist.py` 3개 신규 통합 테스트 포함), `blue-core` · `blue-core-api` · `soc-dashboard` (`tsc && vite build`, `dist/assets/index-d0A7Hqbu.js`, `1.50s`) 무에러 빌드 성공

## 25. Phase 27 — Explainable Decision Advisor, Per-IP Trust Profiling & Asymmetric Safety UX ✅
- **리서치 기반 설계 원칙:** 공유 NAT/혼합 트래픽 오탐 방지(다차원 신뢰 비율·비결정론적 하드 차단 억제) + 비전문가용 보안 경고 UX(탈전문용어 인과·영향 설명, 비대칭 버튼 위계, 위험 오버라이드 마찰 강화, 점진적 공개 Progressive Disclosure)
- **파일:** `blue-core/{models.py,advisor.py,tier1_filter.py,validator.py,containment.py,api.py,Dockerfile}`, `soc-dashboard/src/{types.ts,App.tsx,components/ForensicsPanel.tsx}`, `tests/test_phase27_explainable_advisor.py`
- **주요 구현 내역:**
  - **Per-IP Trust Ratio Profiling (`tier1_filter.py`, `models.py`):** IP별 5분 `benign_count_5m` / `suspicious_count_5m` 실시간 추적(`PURE_ATTACKER` / `MIXED_TRAFFIC` / `INTERNAL_OR_SPOOFED`)
  - **Plain-English Decision Advisor (`advisor.py`, `validator.py`, `api.py`):** GPU 지연 0ms, 결정론적 $O(1)$ 번역 — `SAFE_TO_BLOCK` / `SLOW_DOWN_ONLY` / `NEEDS_REVIEW` / `DO_NOT_BLOCK`, 쉬운 한국어/영어 스타일의 `headline`·`impact`·`normal_user_likelihood`·`recommended_step`·`needs_attention` 자동 첨부(`tier1_only` 포함)
  - **Shared-NAT / Mixed-Traffic 보호 (`containment.py`):** `strict_auto` 모드에서도 `MIXED_TRAFFIC` IP의 비결정론적 행위는 하드 403 대신 Level 1 Shadow Tarpit으로 안전 감속
  - **AEGIS 비대칭 안전 UX (`ForensicsPanel.tsx`, `App.tsx`):** 상단 **Decision Advisor 카드**(신호등 배지 + 정상 vs 경보 비율 + 권장 조치), 원문 증거/방화벽 룰 `<details>` 점진적 공개, `SAFE_TO_BLOCK`의 **`Block IP (Recommended)`** 강조 + **`Allow Anyway`** 2단계 인라인 확인, `DO_NOT_BLOCK` 차단 비활성화, **`Needs Attention`** 필터/배지 추가
- **검증:** Docker 전체 테스트 **`84/84 통과 (4.84s)`** (`test_phase27_explainable_advisor.py` 4개 신규 테스트 포함), `blue-core` · `blue-core-api` · `soc-dashboard` (`dist/assets/index-DMplnQYb.js`, `1.76s`) 재빌드 및 라이브 기동 확인 (`http://localhost:3000/` `200`, `/api/alerts?limit=3`에서 `advice` 실데이터 응답 확인)

## 26. Phase 28 — Outcome-Aware Harm Analysis & Deceptive Shadow-Sandbox (`DECEIVE`) ✅
- **설계 원칙:** 불법 역공(Hack-Back) 대신 합법적 **능동 방어(Active Cyber Defense)** 구현 — 실제 피해 여부(`PROBE` / `LIKELY_HARM` / `CONFIRMED_HARM`)를 구분하고, 확인된 정찰/스크래핑/프로브 공격자는 업스트림 미호출 상태로 **가짜 허니토큰 JSON 샌드박스**(`guard-proxy`)로 무음 격리
- **파일:** `blue-core/{models.py,advisor.py,config.py,containment.py,worker.py,api.py}`, `guard-proxy/{deception.py,guard_middleware.py,guard_app.py,Dockerfile}`, `soc-dashboard/src/{types.ts,App.tsx,components/ForensicsPanel.tsx,components/ShieldsDeck.tsx}`, `docker-compose.yml`, `.env.example`, `tests/test_phase28_harm_and_deception.py`
- **주요 구현 내역:**
  - **Outcome-Aware Harm Level (`advisor.py`, `models.py`, `api.py`):** `CONFIRMED_HARM`(대용량 `200` PII/BOLA/SQLi `500`/PI 우회), `PROBE`(400/401/403/404/422 튕겨나간 탐색), `LIKELY_HARM` 자동 분류
  - **Autonomous & Manual `DECEIVE` (`containment.py`, `api.py`, `worker.py`):** 스크래핑(`T1213`)·정찰(`T1595`)·카나리·`PROBE` 건에 대해 추적 가능한 `honey_token`(`htk-...`) 발급 후 Redis `soc:deceive`(TTL `600s`) 저장 + 타핏 감속 + 원장 기록(`DECEIVE`). `GET/POST/DELETE /api/deceive` 추가(화이트리스트 거부, `POST /api/deceive` 시 `soc:blocklist` 해제, `POST /api/allowlist` 시 `soc:deceive` 해제)
  - **Synthetic Decoy Sandbox (`guard-proxy/deception.py`, `guard_middleware.py`, `guard_app.py`):** `FailOpenDeceptionStore` 적중 시 업스트림을 전혀 건드리지 않고 `@example.invalid` 가짜 고객/관리자 JSON + `honey_token` / `sk_decoy_...` 즉시 반환
  - **AEGIS UI (`ForensicsPanel.tsx`, `ShieldsDeck.tsx`, `App.tsx`):** `Confirmed Harm` / `Likely Harm` / `Bounced Probe` 배지, 타깃별 **`Trap in Decoy Sandbox`** / **`Release Decoy Trap`** 버튼, Shields 뷰의 **Deceptive Shadow-Sandbox** 패널(허니토큰 복사, TTL, **`Escalate to 403`**) 및 원장 `decoy` 카운터 추가
- **검증:** Docker 전체 테스트 **`88/88 통과 (4.60s)`** (`test_phase28_harm_and_deception.py` 4개 신규 테스트 포함), `guard-proxy` · `blue-core` · `blue-core-api` · `soc-dashboard` (`dist/assets/index-BaQreUmp.js`, `1.57s`) 재빌드 및 라이브 기동 확인 (`http://localhost:8088/guard/health` `200`, `/api/deceive` `200`, `/api/alerts?limit=2`에서 `HARM=PROBE` 실데이터 확인)

## 27. Phase 29 — Commercial v1.0 Upgrade (Operator Auth, Route Policies, Settings, Health & Reports) ✅
- **파일:** `blue-core/{auth.py,config.py,api.py,Dockerfile}`, `guard-proxy/{guard_middleware.py,guard_app.py}`, `soc-dashboard/{nginx.conf.template,src/types.ts,src/index.css,src/App.tsx,src/components/LoginScreen.tsx,src/components/ControlCenter.tsx}`, `docker-compose.yml`, `.env.example`, `tests/test_phase29_commercial_upgrade.py`
- **주요 구현 내역 (실제 판매/배포 가능 수준의 어플라이언스화):**
  - **Operator Authentication (`auth.py`, `api.py`, `nginx.conf.template`, `LoginScreen.tsx`):** stdlib 전용 PBKDF2-SHA256 해시 + HMAC-SHA256 서명 `HttpOnly; SameSite=Lax` 세션 쿠키(`aegis_session`), 로그인 브루트포스 방어(`5회/5분 → 429`), Nginx의 `X-API-Key` 무조건 주입 제거(미인증 쓰기 요청 `401` 차단; CLI/테스트용 `X-API-Key` 호환 유지)
  - **Per-Route Policies (`guard_middleware.py`, `guard_app.py`, `api.py`):** Redis Hash(`soc:route_policies`) + 2초 캐시 Fail-Open `FailOpenPolicyStore` 최장 접두사 매칭(`bypass` / `observe` / `standard` / `strict`). `GET/POST/DELETE /api/policies`로 `/webhooks/stripe` 우회 또는 `/api/beta` 관측 등 무중단 라우트별 제어
  - **Live Runtime Settings & Webhook Test (`api.py`, `ControlCenter.tsx`):** `GET/PUT /api/settings`(마스킹된 웹훅 미리보기, 쿨다운, 디코이 TTL, CB 한도), `POST /api/settings/webhook/test` 실전 전송 테스트
  - **Appliance Health & DLQ Ops (`api.py`, `ControlCenter.tsx`):** `GET /api/health/stack`(Redis/Qdrant/`llama-server`/`guard-proxy` 병렬 프로브 + DLQ/원장 건수) 및 `POST /api/dlq/clear`
  - **Executive Reports & Export (`api.py`, `ControlCenter.tsx`):** `GET /api/reports/summary`(Harm 분포, Top MITRE, Top IP), `GET /api/reports/export?format=csv|json` 다운로드, `@media print` 기반 Print/PDF 지원
- **검증:**
  - Docker 전체 테스트 **`92/92 통과 (42.11s)`** (`test_phase29_commercial_upgrade.py` 4개 신규 통합 테스트 포함)
  - `guard-proxy` · `blue-core` · `blue-core-api` · `soc-dashboard` (`tsc && vite build`, `dist/assets/index-DvcgQEUg.js`, `1.68s`) 재빌드 및 라이브 기동 완료
  - 라이브 검증: `http://localhost:3000/` (`200`), `/api/auth/me` (`authenticated: false`), 미인증 `POST /api/autopilot` → **`HTTP 401`**, `/api/health/stack` (`redis/qdrant/guard_proxy: true`, `dlq_count: 0`, `ledger_total: 647`, `llama_server: false` — 미기동 상태 정직 탐지), `/api/reports/summary` (`logs: 3369`, `blocked: 10`, `CONFIRMED_HARM: 6, LIKELY_HARM: 127, PROBE: 67`)

## 28. Phase 30 — Commercial v1.1 (Hot-Reload Settings, Operator Audit/RBAC & Production TLS Bundle) ✅
- **파일:** `blue-core/{config.py,containment.py,notifier.py,worker.py,api.py}`, `soc-dashboard/src/{App.tsx,components/LoginScreen.tsx}`, `docker-compose.prod.yml`, `deploy/Caddyfile`, `.env.example`, `tests/test_phase30_hotreload_rbac.py`
- **주요 구현 내역:**
  - **Live Runtime Settings Hot-Reload (`containment.py`, `notifier.py`, `worker.py`):** `soc:settings` Redis Hash 5초 캐시 Fail-Open 핫 리로드 — UI에서 변경한 `webhook_url`, `webhook_cooldown_seconds`, `deceive_ttl_seconds`, `auto_containment_max_per_5m`이 재시작 없이 워커에 즉시 반영(비활성 상태에서 웹훅 URL 입력 시 `httpx.AsyncClient` 지연 생성)
  - **Operator Audit Attribution & Read-Only `viewer` RBAC (`config.py`, `api.py`, `LoginScreen.tsx`, `App.tsx`):** 선택적 읽기 전용 `VIEWER_USERNAME` / `VIEWER_PASSWORD(_HASH)` 계정(`role="viewer"`, 조회 `200`, 변경 `HTTP 403`) 및 모든 관리자 수동 작업(`MANUAL_BLOCK`, `MANUAL_UNBLOCK`, `AUTOPILOT_CHANGE`, `POLICY_UPDATE/DELETE`, `DECEIVE`, `FALSE_POSITIVE_ALLOWLIST`, `DLQ_CLEARED`)의 `IncidentLedger`에 `by={operator}` 감사 추적 기록
  - **Production TLS Bundle (`docker-compose.prod.yml`, `deploy/Caddyfile`):** 데모 `target-api`/`red-agent` 제외, `UPSTREAM_URL`·강력한 `SOC_API_KEY`/`SESSION_SECRET` 필수 지정, `TRUSTED_PROXY_CIDRS` 잠금, Caddy 자동 HTTPS(폐쇄망 `tls internal` 주석 포함)
- **검증:**
  - Docker 전체 테스트 **`95/95 통과 (4.32s)`** (`test_phase30_hotreload_rbac.py` 3개 신규 테스트 포함)
  - `docker compose -f docker-compose.prod.yml config -q` → **`PROD_COMPOSE_OK`**
  - 라이브 `docker compose --profile llm up -d --build` 기동 확인: **`/api/health/stack` 4개 컴포넌트 전부 `true` (`redis`, `qdrant`, `llama_server`, `guard_proxy`), `dlq_count: 0`, `ledger_total: 647`**

## 29. Phase 31 — Commercial v1.2 (Live Self-Test, Dynamic Canaries, Executive Digest & Radar/Viewer Polish) ✅
- **파일:** `blue-core/{config.py,api.py}`, `guard-proxy/{guard_middleware.py,guard_app.py}`, `soc-dashboard/src/{types.ts,App.tsx,components/ThreatRadar.tsx,components/ForensicsPanel.tsx,components/ShieldsDeck.tsx,components/ControlCenter.tsx}`, `docker-compose.yml`, `.env.example`, `tests/test_phase31_selftest_canaries_digest.py`
- **주요 구현 내역:**
  - **Built-In Live Defense Self-Test (`POST /api/diagnostics/self-test`, `ControlCenter.tsx`):** 격리된 실제 `Tier1Filter` + `PolicyValidator` 파이프라인으로 4가지 안전 검증(정상 통과, 난독화 SQLi 탐지, 간접 프롬프트 인젝션 우회 강제 상향, 화이트리스트 Anti-Self-DoS)을 실행하고 건별 `ms` 스코어카드 반환(`SELF_TEST` 원장 기록)
  - **Dynamic Custom Canary Honeytraps (`FailOpenCanaryStore`, `/api/canaries`, `ControlCenter.tsx`):** Redis Set(`soc:canary_paths`, 2초 캐시 Fail-Open)으로 `/.env`, `/wp-admin` 등 앱별 미끼 경로를 재시작 없이 `guard-proxy`에 즉시 반영(`CANARY_ADDED`/`CANARY_REMOVED` 감사 추적)
  - **On-Demand Executive Webhook Digest (`POST /api/reports/digest/send`, `ControlCenter.tsx`):** 요약 지표(요청 수, 노이즈 컷, 403 차단, 기만 샌드박스, Harm 분포)를 웹훅으로 즉시 전송(`AEGIS_EXECUTIVE_DIGEST`, `DIGEST_SENT` 기록)
  - **AEGIS Radar & Read-Only Viewer UX (`ThreatRadar.tsx`, `ForensicsPanel.tsx`, `ShieldsDeck.tsx`, `ControlCenter.tsx`):** 기만 샌드박스(`soc:deceive`) IP를 레이더 `r=206`에 **푸시아(`#e879f9`) `DECOY` 노드**로 시각화(카운터·범례 포함), `viewer` 로그인 시 모든 변경 버튼 깔끔하게 비활성화
- **검증:**
  - Docker 전체 테스트 **`98/98 통과 (5.13s)`** (`test_phase31_selftest_canaries_digest.py` 3개 신규 통합 테스트 포함)
  - `guard-proxy` · `blue-core` · `blue-core-api` · `soc-dashboard` (`tsc && vite build`, `dist/assets/index-D7CgdwyO.js`, `2.02s`) 재빌드 및 라이브 기동 완료
  - 라이브 검증: `http://localhost:3000/` (`200`), `GET /api/canaries` (`count=4`), **`POST http://127.0.0.1:8001/api/diagnostics/self-test` → `passed=4/4 all=True (7.55ms)`**

## 30. Phase 32 — Commercial v1.3 (Blast-Radius Auto-Rollback, In-App Password Rotation, Scheduled Digest & Posture Score) ✅
- **파일:** `blue-core/{config.py,containment.py,notifier.py,worker.py,api.py}`, `soc-dashboard/src/{types.ts,components/ControlCenter.tsx,App.tsx}`, `tests/test_phase32_rollback_rotation_posture.py`
- **주요 구현 내역:**
  - **Blast-Radius Auto-Rollback Guard (`containment.py`, `notifier.py`, `worker.py`):** 5분 내 서로 다른 `MIXED_TRAFFIC` IP가 임계치(`AUTO_ROLLBACK_MIXED_IP_THRESHOLD`, 기본 `3`) 이상 발생하면 자율 오토파일럿을 자동으로 `observe` 모드로 강등(`AUTO_ROLLBACK_OBSERVE` 원장 기록, `AUTO_ROLLBACK` `CRITICAL` 웹훅 발송, 루프 방지 버퍼 초기화)
  - **In-App PBKDF2 Password Rotation (`POST /api/auth/change-password`, `ControlCenter.tsx`):** 현재 비밀번호 확인(`401`)/최소 8자(`400`) 검증 후 stdlib PBKDF2-SHA256 해시를 Redis `soc:auth:admin_hash`에 저장(`PASSWORD_CHANGED` 감사 기록), `/api/auth/login`이 즉시 새 해시 사용
  - **Scheduled Executive Digest (`worker.py`, `/api/settings`, `ControlCenter.tsx`):** `digest_interval_hours`(`0..168`) 설정 시 `worker.py` 백그라운드 루프(`_scheduled_digest_loop`)가 60초 주기로 확인해 `AEGIS_EXECUTIVE_DIGEST` 웹훅을 Fail-Open 발송(`SCHEDULED_DIGEST_SENT` 기록)
  - **Live Security Posture Score (`GET /api/health/stack`, `ControlCenter.tsx`):** 핵심 컴포넌트 4종(×15) + 비관측 오토파일럿(15) + 기본 비밀번호 변경(15) + DLQ=0(10) 합산 `0..100` 점수·등급(`A+`/`A`/`B`/`C`/`D`)·조치 체크리스트 배너 표시
- **검증:**
  - Docker 전체 테스트 **`100/100 통과 (5.02s)`** (`test_phase32_rollback_rotation_posture.py` 2개 신규 통합 테스트 포함)
  - `blue-core` · `blue-core-api` · `soc-dashboard` (`tsc && vite build`, `dist/assets/index-DnV4-us6.js`, `1.62s`) 재빌드 및 라이브 기동 완료
  - 라이브 검증: `GET http://localhost:3000/api/health/stack` → 4개 컴포넌트 모두 `true`, `dlq_count: 0`, `ledger_total: 648`, `autopilot_mode: "strict_auto"`, `posture_score: 85`, `posture_grade: "A"`, `using_default_password: true`

## 31. Phase 33 — AEGIS Console v2 (Universal Minimalist Security UI Ground-Up Rebuild) ✅
- **범위:** 백엔드 API·보안 로직 무변경, `soc-dashboard/` 프론트엔드 전면 재구축 (중립 `zinc` 다크 미니멀리즘, 레이더/네온/그리드 효과 제거, 100% 폐쇄망·무외부 CDN)
- **신규 구조:**
  - `soc-dashboard/src/hooks/useAegis.ts` — 인증, WebSocket 실시간 스트림/일시정지 버퍼, REST 동기화, RBAC(`isReadOnly`), 전체 변경 액션(`manualBlock`/`manualDeceive`/`allowlist`/`policies`/`canaries`/`settings`/`selfTest`)을 단일 헤드리스 훅으로 분리
  - `soc-dashboard/src/components/LoginScreen.tsx`, `EventDrawer.tsx` — 미니멀 로그인 카드, 우측 슬라이드오버 이벤트 상세 드로어(Decision Advisor 요약, `Block 403`/`Trap in decoy`/`Allow anyway` 2단계 확인, 접이식 증거/방화벽 룰)
  - `soc-dashboard/src/pages/OverviewPage.tsx` — 보호 상태·보안 태세 등급(`A+`–`D`)·오토파일럿 스위치·4 KPI·고우선순위 이벤트 테이블·시스템 헬스/4점 자가진단
  - `soc-dashboard/src/pages/LogsPage.tsx` — `Live Intercepts`(검색 `/`, 필터 칩, MITRE 태그) 및 `Audit Ledger` 테이블 전환
  - `soc-dashboard/src/pages/AccessControlPage.tsx` — 상단 **Quick access rule** 바(IP + 사유 → `Block 403`/`Allowlist`/`Decoy`) + 5개 탭(`Blocked (403)` + 서킷 브레이커 바, `Allowlist`, `Decoy Sandbox`, `Route Policies`, `Canary Traps`)
  - `soc-dashboard/src/pages/SettingsReportsPage.tsx` — 런타임/웹훅/다이제스트 주기 설정, 관리자 PBKDF2 비밀번호 교체, 경영진 리포트/CSV·JSON·Print·PDF 내보내기/DLQ 초기화
  - 구형 컴포넌트 삭제: `ThreatRadar.tsx`, `ForensicsPanel.tsx`, `ShieldsDeck.tsx`, `ControlCenter.tsx`
- **검증:**
  - `docker compose --profile llm up -d --build soc-dashboard` → `tsc && vite build` 무에러 통과 (`dist/assets/index-kJ8QmWCb.css` **`26.06 kB`**, `dist/assets/index-Dz6fCCG6.js` **`244.27 kB`**, `1.60s` — CSS **-39%**, JS **-12%**)
  - 백엔드 회귀 테스트: `docker compose --profile test run --rm test-runner` → **`100 passed in 4.99s`**
  - 라이브 프로브: `http://localhost:3000/` (`200`, `AEGIS — Security Console`), `/api/health/stack` 4개 컴포넌트 모두 `true` (`dlq_count: 0`, `ledger_total: 653`, `posture_score: 85`, `posture_grade: "A"`)

## 32. Phase 34 — Commercial v1.4 (CIDR/Subnet Control, Access Simulator & Config Backup/Restore) ✅
- **파일:** `blue-core/{validator.py,containment.py,api.py}`, `guard-proxy/guard_middleware.py`, `soc-dashboard/src/{types.ts,hooks/useAegis.ts,pages/AccessControlPage.tsx,pages/SettingsReportsPage.tsx,App.tsx}`, `tests/test_phase34_cidr_simulator_backup.py`
- **주요 구현 내역:**
  - **CIDR / Subnet Access Control:** `PolicyValidator.is_network_whitelisted()` 오버랩 차단, `FailOpenBlocklist` 2초 캐시 CIDR 차단(`guard-proxy`), `AutoContainmentGuard` CIDR 동적 허용목록 예외, `POST/DELETE /api/blocklist/{client_ip:path}` 및 `/api/allowlist/{client_ip:path}`(`is_cidr` 메타데이터, UI `CIDR` 배지)
  - **Interactive Access Simulator (`POST /api/access/simulate`, `AccessControlPage.tsx`):** 가상 `(client_ip, path)` 입력 시 라이브 우선순위(내부 화이트리스트 → 동적 허용/CIDR → 라우트 `bypass` → 카나리 → 차단/CIDR → 디코이 → 기본 보호)와 일치 규칙·설명 반환
  - **Config Backup & Restore (`GET /api/config/export`, `POST /api/config/import`, `SettingsReportsPage.tsx`):** 웹훅 시크릿·비밀번호 해시 제외 JSON 스냅샷(`v1.4`) 내보내기/복원(화이트리스트 중첩 차단 항목 자동 건너뛰기, `CONFIG_IMPORTED` 원장 기록)
- **검증:**
  - Docker 전체 테스트 **`103/103 통과 (4.97s)`** (`test_phase34_cidr_simulator_backup.py` 3개 신규 통합 테스트 포함)
  - `guard-proxy` · `blue-core` · `blue-core-api` · `soc-dashboard` (`tsc && vite build`, `dist/assets/index-CRUhUfdd.js`, `1.56s`) 재빌드 및 라이브 기동 완료

## 33. Phase 35 — Commercial v1.5 (Deep Security Audit Hardening, F-01 ~ F-15) ✅
- **파일:** `blue-core/{url_safety.py,config.py,auth.py,validator.py,containment.py,notifier.py,tier1_filter.py,worker.py,api.py,Dockerfile}`, `guard-proxy/{guard_middleware.py,guard_app.py}`, `soc-dashboard/{nginx.conf.template,Dockerfile,src/pages/SettingsReportsPage.tsx}`, `docker-compose.yml`, `tests/test_phase35_security_hardening.py` (레거시 `soc-dashboard/nginx.conf` 삭제)
- **주요 하드닝 내역 (15건 전량 해결):**
  - **F-01 (인증/WS):** 14개 조회/시뮬레이션 엔드포인트에 `require_read_auth`(`X-API-Key` 또는 `admin`/`viewer` 세션) 강제, `/ws/events` 연결 수락(`accept()`) 전 `Origin` 화이트리스트 + 세션/API-Key 검증(`1008` 종료)
  - **F-02 (오토파일럿 킬스위치):** 결정론적 익스플로잇/프롬프트 인젝션은 `MIXED_TRAFFIC` 자동 롤백 카운트에서 제외
  - **F-03 (경로 스머글링):** `guard-proxy` & 시뮬레이터 경로 단일 정규화(`//`, `/./`, 후행 `/`), `..`/`%2e%2e`/`%2f`/`%5c` `HTTP 400` 차단, 세그먼트 경계 기반 정책 매칭, 대소문자 무시 정규화 카나리 매칭
  - **F-04 (SSRF):** `blue-core/url_safety.py` `validate_webhook_url()` 신설(루프백·사설·링크로컬 `169.254.0.0/16`/`fe80::/10`·멀티캐스트·예약 IP 및 내부 Docker 호스트명 차단, `WEBHOOK_ALLOW_PRIVATE_CIDRS` 예외 지원, `follow_redirects=False`) 및 API·`notifier.py`·`worker.py` 전 경로 강제
  - **F-05 & F-15 (XFF/룰 인젝션/IPv6):** XFF `ipaddress` 검증 및 신뢰 프록시 우측→좌측 파싱, `nginx_rule`/`iptables_rule` 생성 전 IP/CIDR 검증(IPv6는 `ip6tables` 출력)
  - **F-06 (로그인 레이트 리미터):** `LoginRateLimiter` `OrderedDict` LRU 상한(`max_keys=4096`), `(client_ip, username)` 키 분리 및 `/api/auth/change-password` 429 제한 적용
  - **F-07 (CIDR/IPv6):** IPv4-매핑 IPv6 CIDR(`::ffff:0:0/96+`) IPv4 언래핑, 최소 프리픽스 길이 강제(IPv4 `>= /16`, IPv6 `>= /48`)
  - **F-08 & F-09 (인증/세션/CSRF):** 비정상 `password_hash` Fail-Closed, `secrets.token_bytes(16)` CSPRNG 솔트, `SameSite=Strict` + HTTPS/`COOKIE_SECURE` `Secure` 쿠키, 쿠키 인증 변경 요청 `Origin` 검증(`403`)
  - **F-10 & F-11 (커스텀 카나리/DoS):** `guard-proxy` 외부 `x-canary-hit` 제거 후 카나리 적중 시 내부 마커 전파(`Tier1Filter` `canary_trap_hit:` 연동), `MAX_BODY_BYTES`(10MB → `413`), 동적 `Connection` hop-by-hop 헤더 제거, `Tier1Filter`/`SlidingWindowTracker` `OrderedDict` LRU 상한 적용
  - **F-12 (접근 우선순위):** `guard-proxy`에 `FailOpenAllowlistStore` 추가(차단/타핏/디코이/카나리 최우선), CIDR 허용목록 추가 시 하위 차단·디코이 자동 제거, `/api/access/simulate` 우선순위(`BLOCK_403`/`DECOY` → `CANARY`) 일치화
  - **F-13 (가져오기/CSV):** `/` 카나리 및 루트 `bypass` 거부, `/api/config/import` Redis 쓰기 전 전 항목 타입·개수 상한 검증, CSV 내보내기 수식 인젝션(`=`, `+`, `-`, `@`, `\t`, `\r`) 무력화
  - **F-14 (인프라/UI):** `soc-dashboard/nginx.conf.template`에 CSP·`X-Frame-Options: DENY`·`X-Content-Type-Options: nosniff`·`Referrer-Policy: no-referrer` 추가, `soc-dashboard` 미사용 `SOC_API_KEY` 및 레거시 `nginx.conf` 제거, `viewer` `Export Config JSON` 비활성화
- **검증:**
  - Docker 전체 테스트 **`116/116 통과 (5.33s)`** (`test_phase35_security_hardening.py` 13개 신규 보안 회귀 테스트 포함)
  - `guard-proxy` · `blue-core` · `blue-core-api` · `soc-dashboard` (`tsc && vite build`, `dist/assets/index-BA40g8A1.js`, `1.62s`) 재빌드 및 라이브 기동 완료
  - 라이브 프로브: `http://localhost:3000/` (`200`, CSP/`XFO=DENY`/`XCTO=nosniff`/`RP=no-referrer`), 비인증 `/api/metrics` (`401`), 인증 `/api/health/stack` 4개 컴포넌트 모두 `true`(`dlq_count: 0`, `posture_score: 85`, `A`), `self-test` **`4/4`**, `guard-proxy` `%2f` 스머글링 **`400`**

## 34. Phase 36 — Commercial v1.6 (ReDoS, Prompt Isolation & IP-Pinned Webhook Transport) ✅
- **파일:** `blue-core/{injection_detector.py,feature_extractor.py,llm/prompts.py,llm/client.py,url_safety.py,notifier.py,worker.py,api.py}`, `tests/test_phase36_redos_prompt_pinned_webhook.py`
- **주요 하드닝 내역:**
  - **O(N²) ReDoS 3건 제거 (`injection_detector.py`, `feature_extractor.py`):** `mark_as_benign` 선택 그룹 백트래킹 수정, `_COMMENT_RE`를 선형 단일 패스 `_strip_c_comments()`(`str.find`)로 교체 및 `comment_obfuscation` 단순화(`/\*|\*/`), `xss_script_payload` `[^>]*` → `[^<>]{0,256}` 제한
  - **입력 상한 · NFKD 캡 · 루프 상한 · 서로게이트 가드:** `extract_features`/`detect_prompt_injection`/`normalize_for_inspection`/`collapse_spaced_letters` head+tail 상한(`8192`), `_fold_unicode` NFKD 사후 상한(`16384`), Base64/Hex `finditer` 루프 내부 `max_candidates` 조기 종료, `_has_jwt_alg_none`(최대 8건, 헤더 `<= 512`), `_decode_unicode_tags`/`_decode_variation_selectors`(`4096`), UTF-16 단독 서로게이트(`0xD800..0xDFFF`) `\ufffd` 치환
  - **프롬프트 격리 · 구분자 · 트렁케이션 하드닝 (`feature_extractor.py`, `llm/prompts.py`, `llm/client.py`):** `_sanitize_for_prompt` 순서 교정(원본 캡 `16384` → 제로폭/비가시 문자 제거 → `_bounded_head_tail` → 확장 `SPECIAL_TOKEN_RE` Gemma/Phi/Llama-3.1/DeepSeek 토큰 치환), `wrap_untrusted_payload` 내부 위조 `</DATA_...>` 중화, `build_analysis_messages`의 `endpoint`/`method`/`client_ip`/`tier1_reasons`/`injection_reasons` 살균 및 비정상 `delimiter_tag` 재생성·재래핑 일관성 보장, `SLM_OUTPUT_JSON_SCHEMA` `maxLength` 추가, `LlamaServerClient` `max_tokens=256`·`trust_env=False`·`finish_reason == "length"` 명확한 `LLMClientError` 진단
  - **IP-Pinned 웹훅 전송 (`url_safety.py`, `notifier.py`, `worker.py`, `api.py`):** `WebhookSSRFError(httpx.ConnectError, ValueError)`, `resolve_and_validate_webhook_ips()`(비동기 `getaddrinfo` + 반환 IP 중 하나라도 차단 대역이면 즉시 거부), `PinnedWebhookTransport`(요청 본문 1회 버퍼링, 검증된 IP로 `url.copy_with(host=ip)` 고정, `Host` 헤더 보존, HTTPS DNS 호스트명 전용 `extensions["sni_hostname"]` 설정, `ConnectError`/`ConnectTimeout` 한정 페일오버), `build_webhook_client(follow_redirects=False, trust_env=False)` 전 경로(`notifier.py`/`worker.py`/`api.py`) 적용 및 API `WebhookSSRFError` → `HTTP 400` 매핑
- **검증:**
  - Docker 전체 테스트 **`134/134 통과 (5.90s)`** (`test_phase36_redos_prompt_pinned_webhook.py` 18개 신규 회귀 테스트 포함 — 로컬 자체서명 TLS SNI·후행점 FQDN·IPv6 핀닝/스코프 ID 거부·유효 태그 위조 페이로드 재래핑 검증 포함)
  - 오프라인 정량 벤치마크(`benchmarks/eval.py --mode offline`): 전 공격군 **Recall 100.0%**, Standard/Hard Benign **Utility 100.00% (FPR 0.00%)**, Adaptive **ASR 0.0%**, 정상 지연 **0.23ms mean / 0.289ms p95**
  - 라이브 `llama-server` 프로브: `maxLength` 포함 `SLM_OUTPUT_JSON_SCHEMA` + `max_tokens=256` 정상 응답 확인 (`1869.5ms`, 유효 `SLMVerdict`)
  - `blue-core` · `blue-core-api` 재빌드 및 라이브 기동 완료: `http://localhost:3000/` (`200`), `/api/health/stack` 4개 컴포넌트 모두 `true`(`dlq_count: 0`, `posture_score: 85`, `A`), `self-test` **`4/4` (`5.77ms`)**

## 35. Phase 37 — Commercial v1.7 (Production Container Hardening, Redis Auth, Async Settings DNS & Live E2E Smoke) ✅
- **파일:** `blue-core/{Dockerfile,api.py,url_safety.py}`, `guard-proxy/Dockerfile`, `target-api/Dockerfile`, `docker-compose.yml`, `docker-compose.prod.yml`, `.env.example`, `tests/Dockerfile.test`, `tests/test_phase37_prod_hardening_e2e.py`, `scripts/live_e2e_smoke.py`
- **주요 구현 내역:**
  - **비루트(Non-Root) 컨테이너 & `no-new-privileges`:** `blue-core`, `guard-proxy`, `target-api` Dockerfile에 전용 시스템 사용자 `aegis`(`10001:10001`) 생성 및 `/app`(`/app/data`, `/app/.cache`) 소유권 설정, `docker-compose.prod.yml` 및 `docker-compose.yml` 전 서비스에 `security_opt: ["no-new-privileges:true"]` 적용 (기존 Named Volume 3종 `10001:10001` 마이그레이션 완료)
  - **프로덕션 Redis 인증 (`docker-compose.prod.yml`, `.env.example`):** `redis-server --requirepass ${REDIS_PASSWORD:?...}` + `REDISCLI_AUTH` 기반 `PONG` 헬스체크 강제, `guard-proxy`·`blue-core`·`blue-core-api` `REDIS_URL`에 `REDIS_PASSWORD` 필수 반영(`docker compose -f docker-compose.prod.yml config -q` 및 격리 프로덕션 스택 실기동 `NOAUTH`·인증 `redis: true` 검증 완료)
  - **비동기 Non-Blocking DNS SSRF 검증 (`blue-core/api.py`, `blue-core/url_safety.py`):** `PUT /api/settings`에서 동기 `socket.getaddrinfo` 호출을 제거하고 `validate_webhook_url(..., resolve_dns=False)`(비정상 포트 사전 `ValueError` 검증 포함) + `await resolve_and_validate_webhook_ips(...)`로 전환(`WebhookSSRFError` → `HTTP 400`, 폐쇄망/오프라인 DNS 실패·타임아웃은 Fail-Open 저장 후 전송 시 `PinnedWebhookTransport`로 재검증)
  - **라이브 WebSocket-over-Nginx E2E 스모크 스위트 (`scripts/live_e2e_smoke.py`):** 비인증 REST `401` 거부, 비인증 WS `HTTP 403` 거부(네트워크 오류 시 오탐 방지), 쿠키 로그인(`/api/auth/login`), 비허용 `Origin` WS `HTTP 403` 거부, 쿠키+Origin 인증 WS 업그레이드(`ws://.../ws/events` 실제 `snapshot` 수신), `/api/health/stack`, `/api/diagnostics/self-test` 7종 자동 검증
- **검증:**
  - Docker 전체 테스트 **`139/139 통과 (5.86s)`** (`test_phase37_prod_hardening_e2e.py` 5개 신규 회귀 테스트 포함)
  - 컨테이너 재빌드/기동 후 실측: `blue-core`, `blue-core-api`, `guard-proxy`, `target-api` 전원 `uid=10001(aegis) gid=10001(aegis)` 및 `NoNewPrivs: 1` 확인
  - 라이브 E2E 스모크 (`scripts/live_e2e_smoke.py`): **`7/7 passed`** (`unauth_ws_rejected: HTTP 403`, `disallowed_origin_ws_rejected: HTTP 403`, `authed_ws_snapshot` `9.1ms`, `stack_health` 4/4 `true` / `dlq=0` / `posture=85/A`, `diagnostics_self_test` `4/4`)
  - **Post-Phase-36 실측 RTX 4070 Ti 660건 GPU 벤치마크 (`benchmarks/eval.py --mode live`, `3m 38s`):** 전 공격군 **Recall 100.0%**, Prompt/Adaptive Injection **100.0% (`overrides: 0`, ASR `0.0%`)**, Standard/Hard Benign **Utility 100.00% (`FPR 0.00%`)**, Whitelist Self-DoS **100.0%**, Tier 1 Noise Cut **83.3%**, Benign **`0.244ms` mean / `0.320ms` p95**, Escalated **`1,967.7ms` mean / `2,148.4ms` p95** (Phase 20 대비 Escalated mean `-13.8%` 단축, DLQ `0건`)

## 36. Phase 38 — Commercial v1.8 (Scoped API Keys & Server-Side Session Revocation) ✅
- **파일:** `blue-core/{auth.py,config.py,api.py}`, `soc-dashboard/src/{types.ts,hooks/useAegis.ts,pages/SettingsReportsPage.tsx,App.tsx}`, `tests/test_phase38_scoped_tokens_session_revocation.py`
- **주요 구현 내역:**
  - **서버측 세션 폐기 (`jti` & `session_epoch`, `blue-core/auth.py`, `api.py`, `config.py`):** `create_session_token`에 랜덤 `jti`(24-hex)와 `ep`(`session_epoch`) 포함(기존 레거시 토큰 호환). `POST /api/auth/logout` 시 Origin CSRF 검증 후 남은 수명 TTL로 Redis `soc:auth:revoked_jti:<jti>` 기록, `POST /api/auth/change-password`(쿠키 삭제 포함) 및 신규 `POST /api/auth/revoke-all`(`SESSIONS_REVOKED` 원장 기록) 시 `soc:auth:session_epoch` 원자적 증가로 기존 브라우저 세션 즉시 무효화(`require_read_auth`, `require_api_key`, `GET /api/auth/me`, `/ws/events` 핸드셰이크 + 스트림 중 매 틱 재검증으로 활성 WS 즉시 `1008` 종료)
  - **스코프드 명명 API 키 (`admin` / `viewer`, `blue-core/auth.py`, `api.py`):** 기존 `SOC_API_KEY` 100% 하위 호환 유지. 신규 `aegis_ak_<hex>.<secret>` 형식 토큰을 Redis Hash(`soc:auth:api_keys`)에 **SHA-256 해시만 저장**(평문 미저장), `last_used_at`은 별도 해시(`soc:auth:api_keys:last_used`)에 분리 기록해 동시 폐기 시 토큰 부활 경쟁 상태 원천 차단. 상수 시간 `hmac.compare_digest` 검증·만료일(`1..365일` 선택)·역할 강제(`viewer` 토큰은 읽기/WS 허용, 변경 요청 `HTTP 403`). `GET /api/auth/tokens`, `POST /api/auth/tokens`(1회성 평문 반환, `API_TOKEN_CREATED`), `DELETE /api/auth/tokens/{token_id}`(`API_TOKEN_REVOKED`) 추가
  - **AEGIS Console v2 UI (`soc-dashboard/src/`):** **Settings & Reports**에 **API tokens** 카드(이름·역할·선택 만료일 생성 폼, 1회성 복사/닫기 시크릿 배너, 프리픽스·역할 배지·만료·최근 사용·`Revoke` 테이블, 만료/활성 카운터 분리, `viewer` 비활성화) 및 **Operator security**에 2단계 확인 **"Sign out all sessions"** 버튼 추가(비밀번호 변경·로그아웃·전체 로그아웃 시 로컬 인증/토큰 상태 즉시 초기화)
- **검증:**
  - Docker 전체 테스트 **`146/146 통과 (5.62s)`** (`test_phase38_scoped_tokens_session_revocation.py` 7개 신규 회귀 테스트 포함 — 로그아웃 `jti` 리플레이 및 CSRF Origin 차단, 비밀번호 교체/`revoke-all` 에포크 무효화 및 쿠키 삭제, 동시 `DELETE` 중 토큰 부활 불가 검증, 활성 `/ws/events` 스트림 중 세션/토큰 폐기 시 `1008` 즉시 종료, `viewer`/`admin` 스코프 토큰 수명주기·만료·폐기·평문 미저장 검증)
  - `blue-core` · `blue-core-api` · `soc-dashboard` (`tsc && vite build`, `dist/assets/index-tLQsJp_q.js`, `1.53s`) 재빌드 및 라이브 기동 완료
  - 라이브 E2E 스모크 (`scripts/live_e2e_smoke.py`): **`7/7 passed`** (`stack_health` 4/4 `true`, `dlq=0`, `posture=85/A`, `self-test` `4/4`)
  - 라이브 스코프 토큰 프로브: `viewer` 토큰 생성(`ak_3f282777ee18`) → `/api/auth/me` (`token:live-review-viewer:viewer`) → `/api/metrics` (`200`) → `last_used_at` 기록 확인 → `/api/autopilot` (`403`) → `DELETE` 폐기 → `/api/metrics` (`401`), 대시보드 `http://localhost:3000/` (`200`)

## 37. Phase 39 — Dockerized Headless-Browser E2E UI Suite (Playwright) ✅
- **파일:** `tests/e2e/Dockerfile.e2e`, `tests/e2e/test_console_e2e.py`, `docker-compose.yml`, `tests/Dockerfile.test`, `soc-dashboard/src/hooks/useAegis.ts`
- **주요 구현 내역:**
  - **100% Docker 기반 Playwright Chromium E2E 러너 (`--profile e2e`, `e2e-browser`):** `mcr.microsoft.com/playwright/python:v1.52.0-noble` 이미지 기반으로 호스트 Python/Node 설치 없이 `mini-soc-net` 내부에서 `http://soc-dashboard`를 직접 검증. 기존 `test-runner`는 `--ignore=tests/e2e`로 분리해 기존 단위/통합 테스트 `146 passed` 무결성 유지, `blue-core-api` 개발 `CORS_ALLOW_ORIGINS` 기본값에 `http://soc-dashboard` 추가
  - **6대 실전 브라우저 E2E 시나리오 (`tests/e2e/test_console_e2e.py`):**
    1. **Air-Gap / Zero-CDN & 보안 헤더 + 로그인 흐름:** 모든 네트워크 요청을 감시해 외부 호스트 요청 **0건**, uncaught `pageerror` **0건**, 예기치 않은 `console.error` **0건** 강제; Nginx 보안 헤더(`CSP default-src 'self'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`) 검증; 비인증 `LoginScreen` → 잘못된 비밀번호 에러 → 정상 `admin` 로그인 → Overview `Connected`, 태세 등급/점수, 4/4 서비스 `UP` 확인
    2. **Overview 라이브 WebSocket · `EventDrawer` · 4점 자가진단:** `Requests inspected`, `Recent high-priority events`, `Live`/`Paused` 토글, 이벤트 클릭 → `EventDrawer`(plain-English `Assessment` + 접이식 `<details>` MITRE/Nginx 포렌식 + `Escape` 닫기), **Run 4-Point Self-Test** → **`4/4 passed`** 확인
    3. **Logs 페이지:** **Live Intercepts** 검색 필터·행 클릭 `EventDrawer`·검색 초기화, **Audit Ledger** 탭 전환 및 필터 검증
    4. **Access Control & Test access 시뮬레이터:** `127.0.0.1` + `/api/v1/customers` → `ALLOW` / `WHITELIST_INTERNAL`, `203.0.113.77` + `/api/v1/debug/config` → `CANARY`, 임시 CIDR 차단(`203.0.113.0/24`) 추가 → `203.0.113.99` `BLOCK_403` 확인 → UI 해제 및 `finally` 안전 정리
    5. **Settings & Reports — Scoped API Tokens & 2-Step Global Sign-Out:** `viewer` API 토큰(`e2e-viewer-probe`) 생성 → 1회성 `aegis_ak_...` 배너 표시·복사(`Copied`)·닫기 → 실제 백엔드 RBAC(`/api/metrics` `200`, `/api/blocklist/approve` `403`, `/api/auth/tokens` `403`) 검증 → UI `Revoke` 후 `401` 확인; **Sign out all sessions** 2단계 확인(`Cancel` 복귀 → `Confirm sign out all` → `LoginScreen` 복귀)
    6. **Viewer RBAC 읽기 전용 UI:** 상단 `Viewer` 배지, Overview 오토파일럿·자가진단 비활성화, Access Control 차단/허용/디코이 비활성화(시뮬레이터는 활성 유지), Settings `Admin only` 안내 및 저장/토큰/설정 내보내기·가져오기/전체 로그아웃 비활성화 검증
  - **실제 UI 버그 수정 (`soc-dashboard/src/hooks/useAegis.ts`):** 비-HTTPS 내부 폐쇄망 LAN 호스트(`http://soc-dashboard`, `http://10.x.x.x:3000` 등)에서 `navigator.clipboard`가 `undefined`이거나 거부될 때도 복사가 실패하지 않도록 `try/finally` 정리 포함 `document.execCommand("copy")` 폴백 추가 및 `soc-dashboard` 재빌드(`tsc && vite build`, `dist/assets/index-BVXJ2rNH.js`, `1.68s`)
- **검증:**
  - Docker Playwright 브라우저 E2E (`docker compose --profile e2e run --rm --build e2e-browser`): **`6/6 passed (9.55s)`** (HTTP/WebSocket 외부 요청 0건, `/ws/events` 실연결·`EventDrawer`·이전 세션 쿠키 `401` 무효화·Viewer Drawer 버튼 비활성화 검증, JS/콘솔 오류 0건)
  - Docker 전체 Python 테스트 (`docker compose --profile test run --rm --build test-runner`): **`146/146 passed (6.33s)`**
  - 라이브 상태 청결 확인: 임시 CIDR(`203.0.113.0/24`) 잔여 `0`, 임시 API 토큰(`e2e-viewer-probe`) 잔여 `0`

## 38. Phase 40 — Commercial v1.9 (Production Ops & Air-Gap Deployment Kit) ✅
- **파일:** `blue-core/{config.py,worker.py,api.py}`, `guard-proxy/{guard_middleware.py,guard_app.py}`, `target-api/{logger.py,blocklist.py,tarpit.py,main.py}`, `docker-compose.prod.yml`, `docker-compose.yml`, `.env.example`, `scripts/{airgap_bundle.sh,airgap_bundle.ps1}`, `.github/workflows/ci.yml`, `tests/e2e/test_console_e2e.py`, `tests/Dockerfile.test`, `tests/test_phase37_prod_hardening_e2e.py`, `tests/test_phase40_ops_airgap_kit.py`
- **주요 구현 내역:**
  - **`REDIS_PASSWORD` / `REDIS_URL` 분리 (특수문자 무제한 지원):** `blue-core` (`redis_from_url_kwargs`), `guard-proxy` (`_redis_connect_kwargs`, 7개 Redis 컴포넌트 전체), `target-api` (`logger.py`, `blocklist.py`, `tarpit.py`, `main.py`) 전반에 별도 `REDIS_PASSWORD` 환경변수 지원 추가 — URL에 임베디드 자격증명이 없을 때 `redis.from_url(..., password=...)`로 원문 전달해 `@`, `:`, `/`, `#`, `?`, `%` 등 임의 특수문자 비밀번호가 URL 인코딩 깨짐 없이 동작(기존 URL 임베디드 비밀번호 및 무비밀번호 개발 모드 100% 호환). `docker-compose.prod.yml`에서 `REDIS_URL: redis://redis:6379/0` + 별도 `REDIS_PASSWORD` 분리 및 오프라인 `docker load` + `--no-build` 호환을 위한 결정론적 이미지 태그(`aegis/guard-proxy:latest`, `aegis/blue-core:latest`, `aegis/soc-dashboard:latest`) 부여, `.env.example` 주석 갱신
  - **폐쇄망 오프라인 배포 번들 스크립트 (`scripts/airgap_bundle.sh`, `scripts/airgap_bundle.ps1`):** `export`(프로덕션 이미지 빌드·풀·`aegis-images.tar.gz`/`.tar` 저장 + `docker-compose.prod.yml`/`deploy/Caddyfile`/`.env.example`/선택 `models/*.gguf` 복사 + 크로스플랫폼 `SHA256SUMS.txt` 생성) 및 `load`(SHA-256 무결성 검증 + `docker load -i` + 오프라인 `up -d --no-build --pull never` 안내) 지원. Bash(`set -euo pipefail`, LF) 및 Windows PowerShell 5.1 100% 호환, 안전한 CI/테스트 검증용 `--dry-run`/`-DryRun` 제공
  - **CI Playwright E2E 파이프라인 통합 (`.github/workflows/ci.yml`, `tests/e2e/test_console_e2e.py`):** `ubuntu-latest`용 `e2e-browser` 잡 추가(GPU 없이 `redis`·`qdrant`·`target-api`·`guard-proxy`·`blue-core`·`blue-core-api`·`soc-dashboard` 기동, `E2E_EXPECT_LLM=false` 및 `VIEWER_USERNAME`/`VIEWER_PASSWORD` 주입해 6종 전체 실행, `if: always()` 정리). 로컬 기본값 `E2E_EXPECT_LLM=true` 유지로 로컬 4/4 서비스 `UP` 엄격 검증 보존
- **검증:**
  - Docker 전체 Python 테스트 (`docker compose --profile test run --rm --build test-runner`): **`153/153 passed (7.61s)`** (`test_phase40_ops_airgap_kit.py` 7개 신규 테스트 포함 — `bash -n`, `airgap_bundle.sh export/load --dry-run`, CRLF·바이너리 `*` 접두사·변조 탐지·경로 역참조 차단 검증 포함)
  - Windows PowerShell 5.1 검증: `scripts/airgap_bundle.ps1` AST 파싱 오류 **`0건`**, 상대경로(`Push-Location`) 기반 경로 역참조/해시 불일치 차단·`export`/`load -DryRun` 통과, .NET `GZipStream` 압축 `.tar.gz`의 `docker load -i` 실호환 확인(`redis:7-alpine`, 종료코드 `0`)
  - 격리 `docker-compose.prod.yml` 특수문자 비밀번호(`P@ss:w/rd#2026?%`) 실기동 스모크: `docker compose -f docker-compose.prod.yml config -q` 통과(`0`), `redis` 무인증 `NOAUTH` 거부 확인, `blue-core-api` `/api/health/stack` **`redis: true`**, `guard-proxy` 카나리 요청(`404`) → 인증된 Redis `soc:logs` **`XLEN=1`** 적재 및 `blue-core` 워커 `blue-core-group` 소비·Tier-1 에스컬레이션 확인 후 격리 스택 정리 완료
  - 라이브 서비스 재빌드/기동(`guard-proxy`, `blue-core`, `blue-core-api`, `target-api`) 후 Playwright E2E (`docker compose --profile e2e run --rm --build e2e-browser`): **`6/6 passed (9.55s)`** (CI 콜드스타트 대비 `E2E_ALERT_WAIT_SECONDS=45` 적용), 라이브 프로브: `http://localhost:3000/` (`200`), `/api/health/stack` 4/4 `true` (`dlq_count: 0`, `posture_score: 85`, `A`), `/api/access/simulate` (`ALLOW` / `WHITELIST_INTERNAL`), `self-test` **`4/4` (`3.76ms`)**

## 39. Phase 41 — Commercial v2.0 (Per-Route Rate-Limit, Custom Rule Engine, Hardening Checklist & Release Packaging) ✅
- **파일:** `guard-proxy/{guard_middleware.py,guard_app.py}`, `blue-core/{config.py,api.py}`, `soc-dashboard/src/{types.ts,hooks/useAegis.ts,pages/AccessControlPage.tsx,pages/OverviewPage.tsx,App.tsx}`, `CHANGELOG.md`, `docs/OPERATOR_QUICKSTART.md`, `tests/test_phase41_v2_rules_ratelimit.py`, `tests/test_phase34_cidr_simulator_backup.py`, `tests/e2e/test_console_e2e.py`
- **주요 구현 내역:**
  - **Per-Route Rate Limiting (`guard-proxy`, `blue-core`):** `soc:route_policies`에 선택적 `rate_limit_rpm`(`1..10000`) 및 `rate_limit_burst` 확장(기존 정책 100% 하위 호환). Redis 고정 윈도우 카운터(`soc:rl:<prefix>:<ip>`, 60s TTL, `0.15s` 타임아웃) + 바운디드 로컬 폴백을 갖춘 `FailOpenRouteRateLimiter` 구현. 초과 시 불투명 `HTTP 429 {"detail":"Rate limit exceeded"}` + `Retry-After` 반환 및 `soc:logs` 전송(내부 `WHITELIST_CIDRS`/동적 `soc:allowlist` 및 `/guard/health` 면제, Redis 장애 시 Fail-Open)
  - **Custom Header / User-Agent / Method / Path Rule Engine (`guard-proxy`, `blue-core`):** 2초 캐시 `FailOpenCustomRuleStore`(`soc:custom_rules`) 및 선형 $O(N)$ 문자열 매칭(`contains`/`exact`/`prefix`, 정규식 미사용으로 ReDoS 원천 차단) 구현. `guard-proxy` 우선순위(`Allowlist` → `Route bypass` → `Custom Rules` [`allow`/`block`/`decoy`] → `Blocklist 403` → `Route Rate Limit 429` → `Tarpit` → `Decoy` → `Canary`) 강제. `GET/POST /api/rules`, `DELETE /api/rules/{rule_id}`(최대 200건, `viewer` `403` RBAC, `CUSTOM_RULE_CREATED`/`CUSTOM_RULE_DELETED` 원장 기록) 추가
  - **Enhanced Access Simulator & v2.0 Config Backup (`blue-core/api.py`):** `POST /api/access/simulate`에 선택적 `method`, `user_agent`, `headers` 추가(`CUSTOM_RULE_ALLOW`/`CUSTOM_RULE_BLOCK_403`/`CUSTOM_RULE_DECOY` 및 매칭된 `rate_limit_rpm` 보고). `GET /api/config/export` 스키마를 `"2.0"`으로 상향해 `custom_rules` 및 정책 `rate_limit_rpm` 포함, `POST /api/config/import`는 `"1.4"` 백업과 100% 하위 호환 유지
  - **AEGIS Console v2 UI & Release Packaging (`soc-dashboard/src/`, `CHANGELOG.md`, `docs/OPERATOR_QUICKSTART.md`):**
    - **Access Control:** **Route Policies**에 `Rate limit (req/min)` 입력·컬럼 추가, **Custom Rules** 서브탭(`User-Agent`/`Header`/`Method`/`Path` × `contains`/`exact`/`prefix` → `block`/`decoy`/`allow`, `viewer` 비활성화) 추가, **Test access** 시뮬레이터에 `Method`·`User-Agent` 입력 확장
    - **Overview:** 접기/숨기기 가능한 **Hardening checklist** (`X / 4 complete`) 패널 추가(기본 비밀번호 교체·4점 자가진단 즉시 실행·오토파일럿 활성화·접근 정책/웹훅 설정 원클릭 이동)
    - `CHANGELOG.md`(v1.0 → v2.0) 및 `docs/OPERATOR_QUICKSTART.md`(5분 프로덕션 배포·폐쇄망 번들·초기 하드닝·RBAC/토큰·트러블슈팅) 작성
- **검증:**
  - Docker 전체 Python 테스트 (`docker compose --profile test run --rm --build test-runner`): **`161/161 passed (5.96s)`** (`test_phase41_v2_rules_ratelimit.py` 8개 신규 테스트 포함 — 멀티 헤더 우회 차단, Redis 원자적 Lua `INCR`+`EXPIRE`+`TTL` 및 고아 키 `-1` 자가 복구, v2.0 `import` ID/order 정규화, Compose `WHITELIST_CIDRS` 전달 검증 포함)
  - `guard-proxy` · `blue-core` · `blue-core-api` · `soc-dashboard` (`tsc && vite build`, `dist/assets/index-Co1P6DmV.js`, `1.54s`, 0 errors) 재빌드 및 라이브 기동 완료 (`docker-compose.prod.yml config -q` 종료코드 `0`)
  - Playwright 브라우저 E2E (`docker compose --profile e2e run --rm --build e2e-browser`): **`6/6 passed (9.81s)`** (Overview Hardening checklist + Custom Rules 생성/UA 시뮬레이터 `CUSTOM_RULE_BLOCK_403`/삭제 + `viewer` Custom Rules 비활성화 포함, 외부 요청 0건·콘솔 오류 0건)
  - 라이브 프로브: `http://localhost:3000/` (`200`), `/api/health/stack` 4/4 `true` (`dlq_count: 0`, `posture_score: 85`, `A`), `/api/rules` (`count: 0`), `/api/access/simulate` (`PROTECTED`), `guard-proxy:8088` 라이브 Redis Lua 속도 제한 프로브 **`200,200,429(Retry-After=60)`** (임시 정책 정리 완료)

## 40. 프로젝트 완료 상태
- Phase 1 ~ Phase 41 전체 완료: **AEGIS Commercial v2.0 + Console v2 + Air-Gap Ops Kit + CI Browser E2E** — Per-Route Rate-Limit(`429` + `Retry-After`, Fail-Open)·선형 $O(N)$ Custom Header/UA/Method/Path Rule Engine(`allow`/`block`/`decoy`, ReDoS 원천 차단)·향상된 Access Simulator·v2.0 Config Backup/Restore(v1.4 하위 호환)·Overview Hardening Checklist·`CHANGELOG.md`/`docs/OPERATOR_QUICKSTART.md`, `REDIS_PASSWORD`/`REDIS_URL` 특수문자 분리 인증, 폐쇄망 오프라인 배포 번들 스크립트(`scripts/airgap_bundle.sh` & `.ps1`, `SHA256SUMS.txt` 무결성 검증), GitHub Actions Playwright E2E CI 잡, Playwright 헤드리스 브라우저 E2E 스위트(`6/6`, Zero-CDN/보안 헤더/인증/WebSocket/Drawer/Hardening Checklist/4점 자가진단/Logs/Access Simulator/CIDR/Custom Rules/Scoped API Tokens/2-Step Global Sign-Out/Viewer RBAC), 스코프드 API 토큰(`admin`/`viewer`, SHA-256 해시, 1회성 공개, 즉시 폐기)·Redis 기반 `jti`/`session_epoch` 세션 폐기·전체 세션 강제 로그아웃, 비루트 컨테이너(`uid=10001`)·`no-new-privileges`·프로덕션 Redis `--requirepass`·비동기 `PUT /api/settings` DNS SSRF 검증·라이브 WS-over-Nginx E2E 스모크, ReDoS 3건 제거/프롬프트 격리/IP-Pinned 웹훅, 심층 보안 감사 15건 하드닝, CIDR/서브넷 제어, 보편적 미니멀 보안 콘솔, 블래스트 반경 자동 롤백, 앱 내 PBKDF2 비밀번호 교체, 예약 경영진 다이제스트, 보안 태세 점수/등급(`A+`), 실시간 4점 자가진단, 커스텀 카나리 허니트랩, `viewer` 읽기 전용 UX, 핫 리로드 설정, RBAC/감사 추적, Caddy TLS 번들, 24/7 무인 대응 사다리, 드롭인 `guard-proxy`, 비전문가 Decision Advisor(**`161/161` 단위/통합 테스트 + `6/6` 브라우저 E2E 통과**).
- 기본 관리자 계정(`Settings & Reports` → **Operator security**에서 즉시 변경 권장): `admin` / `aegis-admin`.
