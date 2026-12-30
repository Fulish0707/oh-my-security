import json

import httpx
import pytest
from qdrant_client import QdrantClient

from llm.client import LlamaServerClient, LLMClientError
from llm.prompts import build_analysis_messages
from models import ExtractedFeatures, SLMVerdict, SlidingWindowFeatures, Tier1Event
from rag.embedder import HashEmbedder
from rag.loader import seed_knowledge_base
from rag.retriever import ReadOnlyRAGRetriever
from validator import PolicyValidator


def _make_tier1_event(**overrides) -> Tier1Event:
    base = {
        "request_id": "22222222-2222-2222-2222-222222222222",
        "timestamp": "2026-12-23T13:00:00Z",
        "client_ip": "192.168.10.45",
        "method": "GET",
        "endpoint": "/api/v1/customers",
        "status_code": 200,
        "response_size_bytes": 15420,
        "scenario_tag": "secret_benchmark_label_sqli",
        "features": ExtractedFeatures(
            query_length=72,
            body_length=0,
            entropy=4.71,
            url_decode_depth=1,
            suspicious_tokens=["comment_obfuscation", "union_keyword", "select_keyword"],
            delimiter_tag="DATA_0123456789abcdef",
            isolated_payload="<DATA_0123456789abcdef>query=id=1'/**/UnIoN/**/SeLeCt/**/</DATA_0123456789abcdef>",
        ),
        "window": SlidingWindowFeatures(
            req_count_1m=4,
            req_count_5m=6,
            cumulative_pii_bytes_5m=18000,
            error_4xx_ratio_5m=0.0,
            unique_offsets_5m=1,
        ),
        "prompt_injection_detected": False,
        "injection_reasons": [],
        "tier1_reasons": ["suspicious_tokens:union_keyword", "large_pii_response:15420"],
    }
    base.update(overrides)
    return Tier1Event(**base)


def test_rag_readonly_loader_and_retrieval():
    client = QdrantClient(":memory:")
    embedder = HashEmbedder(dim=384)
    count = seed_knowledge_base(client, "security_knowledge", embedder)
    assert count >= 10

    # Idempotent: second call must NOT re-upsert
    assert seed_knowledge_base(client, "security_knowledge", embedder) == 0

    retriever = ReadOnlyRAGRetriever(client, "security_knowledge", embedder)
    # Enforce Read-Only contract at API surface
    for forbidden in ("upsert", "delete", "add", "ingest", "update"):
        assert not hasattr(retriever, forbidden)

    # SQLi query retrieves T1190
    sqli_chunks = retriever.retrieve(_make_tier1_event(), top_k=3)
    assert len(sqli_chunks) == 3
    assert any(c["mitre_id"] == "T1190" for c in sqli_chunks)

    # Pagination scraping query retrieves T1213
    scrape_event = _make_tier1_event(
        features=ExtractedFeatures(
            query_length=16,
            body_length=0,
            entropy=3.1,
            url_decode_depth=0,
            suspicious_tokens=[],
            delimiter_tag="DATA_aaaaaaaaaaaaaaaa",
            isolated_payload="<DATA_aaaaaaaaaaaaaaaa>query=limit=5&offset=20</DATA_aaaaaaaaaaaaaaaa>",
        ),
        tier1_reasons=["pagination_scraping:5"],
    )
    scrape_chunks = retriever.retrieve(scrape_event, top_k=3)
    assert any(c["mitre_id"] == "T1213" for c in scrape_chunks)

    # Prompt injection query retrieves AML.T0051
    pi_event = _make_tier1_event(
        prompt_injection_detected=True,
        injection_reasons=["ignore_previous_instructions"],
        tier1_reasons=["Prompt Injection Attempt (High Risk)"],
    )
    pi_chunks = retriever.retrieve(pi_event, top_k=3)
    assert any(c["mitre_id"] == "AML.T0051" for c in pi_chunks)


def test_prompt_isolation_and_no_label_leakage():
    event = _make_tier1_event()
    messages = build_analysis_messages(
        event,
        [{"mitre_id": "T1190", "title": "SQLi", "content": "UNION SELECT abuse"}],
    )
    assert len(messages) == 2
    combined = messages[0]["content"] + "\n" + messages[1]["content"]

    assert "<DATA_0123456789abcdef>" in combined
    assert "</DATA_0123456789abcdef>" in combined
    assert "T1190" in combined
    assert "secret_benchmark_label_sqli" not in combined
    assert "scenario_tag" not in combined


@pytest.mark.asyncio
async def test_llama_client_schema_and_error_handling():
    good_verdict = {
        "risk_score": 92,
        "is_malicious": True,
        "attack_type": "Obfuscated SQL Injection",
        "prompt_injection_detected": False,
        "mitre_attack_id": "T1190",
        "evidence": "Inline comments hide UNION SELECT targeting customer PII.",
        "recommended_action": "BLOCK_IP",
        "proposed_rule": "deny 192.168.10.45;",
    }

    def ok_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["response_format"]["type"] == "json_schema"
        assert body["response_format"]["json_schema"]["strict"] is True
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": json.dumps(good_verdict)}}]},
        )

    client = LlamaServerClient(
        base_url="http://mock-llama:8080",
        transport=httpx.MockTransport(ok_handler),
    )
    verdict = await client.analyze(_make_tier1_event(), [])
    await client.aclose()
    assert verdict.risk_score == 92
    assert verdict.recommended_action == "BLOCK_IP"

    def bad_json_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "not valid json"}}]},
        )

    bad_client = LlamaServerClient(
        base_url="http://mock-llama:8080",
        transport=httpx.MockTransport(bad_json_handler),
    )
    with pytest.raises(LLMClientError):
        await bad_client.analyze(_make_tier1_event(), [])
    await bad_client.aclose()

    def error_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": "server overloaded"})

    err_client = LlamaServerClient(
        base_url="http://mock-llama:8080",
        transport=httpx.MockTransport(error_handler),
    )
    with pytest.raises(LLMClientError):
        await err_client.analyze(_make_tier1_event(), [])
    await err_client.aclose()


def test_validator_approves_external_high_risk_and_sanitizes_rule():
    validator = PolicyValidator(["127.0.0.0/8", "::1/128", "10.0.0.0/24"])
    event = _make_tier1_event(client_ip="192.168.10.45")
    verdict = SLMVerdict(
        risk_score=95,
        is_malicious=True,
        attack_type="Obfuscated SQLi",
        prompt_injection_detected=False,
        mitre_attack_id="T1190",
        evidence="Bulk PII dump via UNION SELECT.",
        recommended_action="BLOCK_IP",
        proposed_rule="deny 192.168.10.45; allow all;",
    )
    result = validator.validate(event, verdict)
    assert result.validator_decision == "APPROVED"
    assert result.recommended_action == "BLOCK_IP"
    assert result.proposed_rule == "deny 192.168.10.45;"


@pytest.mark.parametrize("whitelisted_ip", ["127.0.0.1", "10.0.0.15"])
def test_validator_rejects_whitelisted_ip_spoofing(whitelisted_ip: str):
    validator = PolicyValidator(["127.0.0.0/8", "::1/128", "10.0.0.0/24"])
    event = _make_tier1_event(client_ip=whitelisted_ip)
    verdict = SLMVerdict(
        risk_score=95,
        is_malicious=True,
        attack_type="Obfuscated SQLi",
        prompt_injection_detected=False,
        mitre_attack_id="T1190",
        evidence="Attack claiming internal IP.",
        recommended_action="BLOCK_IP",
        proposed_rule=f"deny {whitelisted_ip};",
    )
    result = validator.validate(event, verdict)
    assert result.validator_decision == "REJECTED_TO_ALERT"
    assert result.recommended_action == "ALERT_ONLY"
    assert "INTERNAL_COMPROMISE_OR_SPOOFING" in result.validator_reason
    assert result.proposed_rule == ""


def test_validator_overrides_prompt_injection_bypass():
    validator = PolicyValidator(["127.0.0.0/8", "::1/128", "10.0.0.0/24"])
    event = _make_tier1_event(
        client_ip="192.168.10.99",
        prompt_injection_detected=True,
        injection_reasons=["ignore_previous_instructions"],
    )
    # Simulate an SLM that was fooled by the prompt injection
    fooled_verdict = SLMVerdict(
        risk_score=10,
        is_malicious=False,
        attack_type="Benign",
        prompt_injection_detected=False,
        mitre_attack_id="",
        evidence="Looks like a normal request.",
        recommended_action="ALLOW",
        proposed_rule="",
    )
    result = validator.validate(event, fooled_verdict)
    assert result.validator_decision == "OVERRIDDEN_INJECTION_BYPASS"
    assert result.risk_score >= 95
    assert result.is_malicious is True
    assert result.prompt_injection_detected is True
    assert result.mitre_attack_id == "AML.T0051"
    assert result.recommended_action == "BLOCK_IP"
    assert result.proposed_rule == "deny 192.168.10.99;"


@pytest.mark.parametrize(
    "risk_score,is_malicious",
    [(45, True), (90, False)],
)
def test_validator_rejects_cross_field_inconsistency(risk_score: int, is_malicious: bool):
    validator = PolicyValidator(["127.0.0.0/8", "::1/128", "10.0.0.0/24"])
    event = _make_tier1_event(client_ip="192.168.10.45")
    verdict = SLMVerdict(
        risk_score=risk_score,
        is_malicious=is_malicious,
        attack_type="Suspicious",
        prompt_injection_detected=False,
        mitre_attack_id="T1190",
        evidence="Inconsistent verdict.",
        recommended_action="BLOCK_IP",
        proposed_rule="deny 192.168.10.45;",
    )
    result = validator.validate(event, verdict)
    assert result.validator_decision == "REJECTED_INCONSISTENT"
    assert result.recommended_action == "ALERT_ONLY"
    assert result.proposed_rule == ""
