import json
from typing import Any

import httpx
from pydantic import ValidationError

from llm.prompts import SLM_OUTPUT_JSON_SCHEMA, build_analysis_messages
from models import SLMVerdict, Tier1Event


class LLMClientError(Exception):
    """Raised when llama-server call fails, times out, or violates JSON schema."""


class LlamaServerClient:
    """Async client for llama.cpp OpenAI-compatible server with JSON Schema constrained decoding."""

    def __init__(
        self,
        base_url: str,
        timeout_seconds: float = 15.0,
        transport: httpx.AsyncBaseTransport | None = None,
        max_tokens: int = 256,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.max_tokens = max(64, int(max_tokens))
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=httpx.Timeout(timeout_seconds),
            transport=transport,
            trust_env=False,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def analyze(
        self,
        event: Tier1Event,
        rag_chunks: list[dict[str, Any]],
    ) -> SLMVerdict:
        messages = build_analysis_messages(event, rag_chunks)
        payload = {
            "messages": messages,
            "temperature": 0.1,
            "max_tokens": self.max_tokens,
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "soc_verdict",
                    "strict": True,
                    "schema": SLM_OUTPUT_JSON_SCHEMA,
                },
            },
        }

        try:
            resp = await self._client.post("/v1/chat/completions", json=payload)
            resp.raise_for_status()
        except httpx.HTTPError as exc:
            raise LLMClientError(f"llama-server request failed: {exc}") from exc

        try:
            body = resp.json()
            choice = body["choices"][0]
            if choice.get("finish_reason") == "length":
                raise LLMClientError(
                    f"SLM output truncated (finish_reason='length', max_tokens={self.max_tokens})"
                )
            content = choice["message"]["content"]
            parsed = json.loads(content) if isinstance(content, str) else content
            return SLMVerdict.model_validate(parsed)
        except LLMClientError:
            raise
        except (KeyError, IndexError, TypeError, ValueError, ValidationError) as exc:
            raise LLMClientError(f"Invalid SLM JSON output: {exc}") from exc
