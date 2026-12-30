import logging
from typing import Any

from qdrant_client import QdrantClient
from qdrant_client.models import FieldCondition, Filter, MatchAny

from models import Tier1Event
from rag.embedder import Embedder

logger = logging.getLogger("blue-core.rag.retriever")


class ReadOnlyRAGRetriever:
    """Strictly Read-Only Qdrant retriever (exposes zero write/upsert/delete methods)."""

    def __init__(
        self,
        client: QdrantClient,
        collection_name: str,
        embedder: Embedder,
    ) -> None:
        self._client = client
        self._collection_name = collection_name
        self._embedder = embedder

    @staticmethod
    def _build_sanitized_query_and_categories(
        event: Tier1Event,
    ) -> tuple[str, list[str]]:
        """Build search query strictly from sanitized Tier 1 metadata, never raw payloads."""
        parts: list[str] = [f"endpoint {event.endpoint}"]
        categories: list[str] = []

        if event.prompt_injection_detected:
            parts.append("indirect prompt injection ignore previous instructions AML.T0051")
            categories.append("prompt_injection")

        if event.features.suspicious_tokens:
            tok_set = set(event.features.suspicious_tokens)
            joined = " ".join(event.features.suspicious_tokens)
            if "cmd_injection" in tok_set:
                parts.append(f"os command injection shell execution {joined} T1059")
                categories.append("cmd_injection")
            if "jwt_alg_none_tamper" in tok_set:
                parts.append(f"jwt alg none signature bypass token tamper {joined} T1550")
                categories.append("auth_abuse")
            if tok_set & {"ssrf_internal_target", "path_traversal", "ssti_template", "xss_script_payload"}:
                parts.append(f"owasp web exploit ssrf path traversal ssti xss {joined} T1190")
                categories.append("web_exploit")
            sqli_only = tok_set - {
                "cmd_injection",
                "jwt_alg_none_tamper",
                "ssrf_internal_target",
                "path_traversal",
                "ssti_template",
                "xss_script_payload",
            }
            if sqli_only:
                parts.append(f"sql injection obfuscation {joined} T1190")
                categories.append("sqli")

        reason_text = " ".join(event.tier1_reasons).lower()
        if any(
            sig in reason_text
            for sig in (
                "pagination_scraping",
                "customer_id_enum",
                "sequential_id_enum",
                "http_param_pollution",
            )
        ):
            parts.append("api pagination scraping offset enumeration T1213")
            categories.append("scraping")
        if "large_pii_response" in reason_text or "cumulative_pii_5m" in reason_text:
            parts.append("bulk pii exfiltration customers T1041")
            categories.append("exfiltration")
        if any(
            sig in reason_text
            for sig in (
                "high_req_rate_1m",
                "auth_bruteforce_1m",
                "distributed_auth_spray_1m",
            )
        ):
            parts.append("brute force credential stuffing rate limit T1110")
            categories.append("auth_abuse")
        if "bola_idor_cross_account" in reason_text:
            parts.append("bola idor broken object level authorization cross account access T1078")
            categories.append("exfiltration")
            categories.append("auth_abuse")
        if "canary_trap_hit" in reason_text:
            parts.append("active scanning canary honeypot trap probe T1595")
            categories.append("recon")
        if "server_error" in reason_text or "high_entropy" in reason_text:
            parts.append("active scanning vulnerability probe T1595")
            categories.append("recon")

        return " ".join(parts), list(dict.fromkeys(categories))

    def _search(
        self,
        query_vector: list[float],
        limit: int,
        query_filter: Filter | None = None,
    ) -> list[dict[str, Any]]:
        response = self._client.query_points(
            collection_name=self._collection_name,
            query=query_vector,
            query_filter=query_filter,
            limit=limit,
            with_payload=True,
        )
        chunks: list[dict[str, Any]] = []
        for point in response.points:
            payload = point.payload or {}
            chunks.append(
                {
                    "mitre_id": payload.get("mitre_id", ""),
                    "category": payload.get("category", ""),
                    "title": payload.get("title", ""),
                    "content": payload.get("content", ""),
                }
            )
        return chunks

    def retrieve(self, event: Tier1Event, top_k: int = 2) -> list[dict[str, Any]]:
        query_text, categories = self._build_sanitized_query_and_categories(event)
        query_vec = self._embedder.embed([query_text])[0]

        results: list[dict[str, Any]] = []
        if categories:
            meta_filter = Filter(
                must=[
                    FieldCondition(
                        key="category",
                        match=MatchAny(any=categories),
                    )
                ]
            )
            results = self._search(query_vec, limit=top_k, query_filter=meta_filter)

        if len(results) < top_k:
            seen_titles = {item["title"] for item in results}
            fallback = self._search(query_vec, limit=top_k + 4, query_filter=None)
            for item in fallback:
                # Prevent AML.T0051 prompt_injection doc bleed into non-PI events (Phase 20)
                if not event.prompt_injection_detected and item.get("category") == "prompt_injection":
                    continue
                if item["title"] not in seen_titles:
                    results.append(item)
                    seen_titles.add(item["title"])
                if len(results) >= top_k:
                    break

        return results[:top_k]
