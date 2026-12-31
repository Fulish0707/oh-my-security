from __future__ import annotations

import asyncio
import json
from pathlib import Path

from fastapi.middleware.cors import CORSMiddleware

import api as soc_api
from pack_loader import apply_packs_to_redis, load_packs_from_dir
from rag.loader import seed_knowledge_base

ROOT = Path(__file__).resolve().parent.parent


class _FakeRedis:
    def __init__(self) -> None:
        self.hashes: dict[str, dict[str, str]] = {}
        self.sets: dict[str, set[str]] = {}

    async def hget(self, key: str, field: str) -> str | None:
        return self.hashes.get(key, {}).get(field)

    async def hset(self, key: str, field: str, value: str) -> int:
        self.hashes.setdefault(key, {})[field] = value
        return 1

    async def sadd(self, key: str, value: str) -> int:
        bucket = self.sets.setdefault(key, set())
        if value in bucket:
            return 0
        bucket.add(value)
        return 1


class _FakeQdrant:
    def __init__(self) -> None:
        self.created = False
        self.points: list = []

    def collection_exists(self, name: str) -> bool:
        return False

    def create_collection(self, collection_name: str, vectors_config) -> None:
        self.created = True

    def upsert(self, collection_name: str, points: list) -> None:
        self.points.extend(points)


class _FakeEmbedder:
    dim = 3

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [[0.1, 0.2, 0.3] for _ in texts]


def test_load_packs_validates_and_fails_open(tmp_path: Path):
    # Malformed JSON file should be skipped without raising
    (tmp_path / "01_broken.json").write_text("{not valid json", encoding="utf-8")
    (tmp_path / "02_non_object.json").write_text("[1, 2, 3]", encoding="utf-8")

    # Mixed valid and unsafe entries
    (tmp_path / "03_mixed.json").write_text(
        json.dumps(
            {
                "name": "Acme Pack",
                "custom_rules": [
                    {
                        "name": "Valid block",
                        "field": "header",
                        "header_name": "X-Probe",
                        "match_type": "exact",
                        "pattern": "yes",
                        "action": "block",
                    },
                    {
                        "name": "Unsafe action",
                        "field": "user_agent",
                        "match_type": "contains",
                        "pattern": "bad",
                        "action": "hackback",
                    },
                    {
                        "name": "Bad header",
                        "field": "header",
                        "header_name": "bad header!",
                        "match_type": "contains",
                        "pattern": "x",
                        "action": "block",
                    },
                ],
                "route_policies": [
                    {"path_prefix": "/", "mode": "bypass"},
                    {"path_prefix": "/api/auth", "mode": "strict", "rate_limit_rpm": 20},
                ],
                "canaries": [
                    "/",
                    "/guard/health",
                    "/secret/../etc",
                    "/private/canary-one/",
                    "/private/canary-one",
                ],
                "knowledge_docs": [
                    {"id": "k1", "title": "Valid Doc", "content": "Details here"},
                    {"id": "", "title": "Missing ID", "content": "Ignored"},
                ],
            }
        ),
        encoding="utf-8",
    )

    loaded = load_packs_from_dir(tmp_path)
    assert loaded["packs_loaded"] == 1
    assert len(loaded["custom_rules"]) == 1
    assert loaded["custom_rules"][0]["id"] == "pack_acme_pack_1"
    assert loaded["custom_rules"][0]["header_name"] == "x-probe"
    assert [p["path_prefix"] for p in loaded["route_policies"]] == ["/api/auth"]
    assert loaded["route_policies"][0]["rate_limit_rpm"] == 20
    assert loaded["canaries"] == ["/private/canary-one"]
    assert [d["id"] for d in loaded["knowledge_docs"]] == ["k1"]

    # Missing directory fails open cleanly
    empty = load_packs_from_dir(tmp_path / "does-not-exist")
    assert empty["packs_loaded"] == 0
    assert empty["custom_rules"] == []


def test_apply_packs_to_redis_is_non_clobbering(tmp_path: Path):
    (tmp_path / "pack.json").write_text(
        json.dumps(
            {
                "name": "ops",
                "custom_rules": [
                    {
                        "id": "r_ops_1",
                        "name": "Original",
                        "field": "user_agent",
                        "match_type": "contains",
                        "pattern": "nikto",
                        "action": "block",
                    }
                ],
                "route_policies": [
                    {"path_prefix": "/api/admin", "mode": "strict"}
                ],
                "canaries": ["/hidden-dump"],
            }
        ),
        encoding="utf-8",
    )

    fake_redis = _FakeRedis()
    first = asyncio.run(
        apply_packs_to_redis(
            fake_redis,
            tmp_path,
            custom_rules_key="soc:custom_rules",
            route_policies_key="soc:route_policies",
            canary_paths_key="soc:canary_paths",
        )
    )
    assert first == {
        "packs_loaded": 1,
        "rules_added": 1,
        "policies_added": 1,
        "canaries_added": 1,
    }

    # Operator edits rule & policy in the console
    edited_rule = json.loads(fake_redis.hashes["soc:custom_rules"]["r_ops_1"])
    edited_rule["enabled"] = False
    fake_redis.hashes["soc:custom_rules"]["r_ops_1"] = json.dumps(edited_rule)

    edited_pol = json.loads(fake_redis.hashes["soc:route_policies"]["/api/admin"])
    edited_pol["mode"] = "observe"
    fake_redis.hashes["soc:route_policies"]["/api/admin"] = json.dumps(edited_pol)

    # Second run (restart) must NOT overwrite operator edits
    second = asyncio.run(
        apply_packs_to_redis(
            fake_redis,
            tmp_path,
            custom_rules_key="soc:custom_rules",
            route_policies_key="soc:route_policies",
            canary_paths_key="soc:canary_paths",
        )
    )
    assert second == {
        "packs_loaded": 1,
        "rules_added": 0,
        "policies_added": 0,
        "canaries_added": 0,
    }
    assert json.loads(fake_redis.hashes["soc:custom_rules"]["r_ops_1"])["enabled"] is False
    assert json.loads(fake_redis.hashes["soc:route_policies"]["/api/admin"])["mode"] == "observe"


def test_seed_knowledge_base_includes_extra_docs(tmp_path: Path):
    (tmp_path / "base.json").write_text(
        json.dumps(
            [
                {
                    "id": "base-1",
                    "mitre_id": "T1190",
                    "title": "Base doc",
                    "content": "Base content",
                }
            ]
        ),
        encoding="utf-8",
    )
    fake_qdrant = _FakeQdrant()
    count = seed_knowledge_base(
        fake_qdrant,
        "test_col",
        _FakeEmbedder(),
        kb_dir=tmp_path,
        extra_docs=[
            {
                "id": "extra-1",
                "mitre_id": "T1595",
                "title": "Pack doc",
                "content": "Private rule context",
            }
        ],
    )
    assert count == 2
    assert fake_qdrant.created is True
    doc_ids = {p.payload["doc_id"] for p in fake_qdrant.points}
    assert doc_ids == {"base-1", "extra-1"}


def test_cors_allows_patch_and_oss_files_valid():
    cors_mw = [m for m in soc_api.app.user_middleware if m.cls is CORSMiddleware]
    assert cors_mw, "CORSMiddleware must be registered"
    allow_methods = cors_mw[0].kwargs.get("allow_methods", [])
    assert "PATCH" in allow_methods

    assert "Apache License" in (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Threat Model" in (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "docker compose" in (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")

    standalone = (ROOT / "deploy" / "docker-compose.standalone.yml").read_text(encoding="utf-8")
    assert "ENABLE_TIER2_TIER3: ${ENABLE_TIER2_TIER3:-false}" in standalone
    assert 'profiles: ["llm"]' in standalone
    assert "target-api:" not in standalone
    assert "red-agent:" not in standalone

    example_loaded = load_packs_from_dir(ROOT / "deploy" / "packs")
    assert example_loaded["packs_loaded"] >= 1
    assert len(example_loaded["custom_rules"]) >= 1
    assert len(example_loaded["route_policies"]) >= 1
    assert len(example_loaded["canaries"]) >= 1
    assert len(example_loaded["knowledge_docs"]) >= 1
