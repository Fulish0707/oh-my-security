import statistics
import time

from qdrant_client import QdrantClient

from benchmarks.eval import generate_dataset
from config import Settings
from models import (
    ExtractedFeatures,
    SLMVerdict,
    SlidingWindowFeatures,
    Tier1Event,
)
from rag.embedder import HashEmbedder
from rag.loader import seed_knowledge_base
from rag.retriever import ReadOnlyRAGRetriever
from rag.semantic_guard import SemanticInjectionGuard
from tier1_filter import Tier1Filter
from validator import PolicyValidator


class _CountingEmbedder:
    def __init__(self) -> None:
        self.calls = 0

    def embed(self, texts: list[str]) -> list[list[float]]:
        self.calls += 1
        return [[1.0, 0.0, 0.0] for _ in texts]


def test_semantic_guard_lru_cache_avoids_duplicate_embedding():
    guard = SemanticInjectionGuard(cache_size=8)
    counter = _CountingEmbedder()
    guard._embedder = counter  # type: ignore[assignment]
    guard._proto_vecs = [[0.0, 1.0, 0.0]]

    text = "limit=3&offset=0 standard customer listing query"
    r1 = guard.detect(text, threshold=0.74)
    r2 = guard.detect(text, threshold=0.74)
    assert r1 == r2 == (False, 0.0)
    assert counter.calls == 1


def test_rag_retriever_blocks_prompt_injection_bleed_on_non_pi_event():
    client = QdrantClient(":memory:")
    embedder = HashEmbedder(dim=384)
    seed_knowledge_base(client, "security_knowledge", embedder)
    retriever = ReadOnlyRAGRetriever(client, "security_knowledge", embedder)

    event = Tier1Event(
        request_id="p20-rag-1",
        timestamp="2026-12-27T19:00:00Z",
        client_ip="198.51.100.10",
        method="GET",
        endpoint="/api/v1/customers",
        status_code=200,
        response_size_bytes=512,
        features=ExtractedFeatures(
            query_length=24,
            body_length=0,
            entropy=3.4,
            url_decode_depth=0,
            suspicious_tokens=[],
            delimiter_tag="DATA_0123456789abcdef",
            isolated_payload="<DATA_0123456789abcdef>x</DATA_0123456789abcdef>",
        ),
        window=SlidingWindowFeatures(
            req_count_1m=1,
            req_count_5m=1,
            cumulative_pii_bytes_5m=512,
            error_4xx_ratio_5m=0.0,
            unique_offsets_5m=0,
        ),
        prompt_injection_detected=False,
        injection_reasons=[],
        tier1_reasons=["server_error:500"],
    )
    chunks = retriever.retrieve(event, top_k=5)
    assert all(c["category"] != "prompt_injection" for c in chunks)


def test_validator_remaps_erroneous_aml_t0051_on_non_pi_sqli():
    val = PolicyValidator(["127.0.0.0/8"])
    t1_sqli = Tier1Event(
        request_id="p20-val-1",
        timestamp="2026-12-27T19:00:00Z",
        client_ip="198.51.100.55",
        method="GET",
        endpoint="/api/v1/customers",
        status_code=200,
        response_size_bytes=5000,
        features=ExtractedFeatures(
            query_length=30,
            body_length=0,
            entropy=3.8,
            url_decode_depth=0,
            suspicious_tokens=["union_select"],
            delimiter_tag="DATA_0123456789abcdef",
            isolated_payload="<DATA_0123456789abcdef>x</DATA_0123456789abcdef>",
        ),
        window=SlidingWindowFeatures(
            req_count_1m=1,
            req_count_5m=1,
            cumulative_pii_bytes_5m=5000,
            error_4xx_ratio_5m=0.0,
            unique_offsets_5m=0,
        ),
        prompt_injection_detected=False,
        injection_reasons=[],
        tier1_reasons=["suspicious_tokens:union_select"],
    )
    wrong_mitre = SLMVerdict(
        risk_score=90,
        is_malicious=True,
        attack_type="SQLi",
        prompt_injection_detected=False,
        mitre_attack_id="AML.T0051",
        evidence="SQL injection detected.",
        recommended_action="BLOCK_IP",
        proposed_rule="deny 198.51.100.55;",
    )
    out = val.validate(t1_sqli, wrong_mitre)
    assert out.mitre_attack_id == "T1190"

    # When prompt_injection_detected is True, AML.T0051 must be preserved
    t1_pi = t1_sqli.model_copy(update={"prompt_injection_detected": True})
    out_pi = val.validate(t1_pi, wrong_mitre)
    assert out_pi.mitre_attack_id == "AML.T0051"


def test_tier1_benign_mean_latency_under_0_5ms():
    ds = generate_dataset(42)
    benign = [e for e in ds if e.scenario_tag in ("normal", "hard_benign")]
    f_warm = Tier1Filter(Settings())
    for e in benign[:10]:
        f_warm.evaluate(e)

    f = Tier1Filter(Settings())
    latencies_ms: list[float] = []
    for e in benign:
        t0 = time.perf_counter()
        assert f.evaluate(e) is None
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    mean_ms = statistics.mean(latencies_ms)
    assert mean_ms < 0.5, f"Expected benign mean < 0.5ms, got {mean_ms:.3f}ms"
