from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import re
from typing import Any

logger = logging.getLogger("blue-core.pack_loader")

MAX_PACK_RULES = 64
MAX_PACK_POLICIES = 64
MAX_PACK_CANARIES = 64
MAX_PACK_DOCS = 100

VALID_FIELDS = frozenset({"user_agent", "header", "method", "path"})
VALID_MATCH_TYPES = frozenset({"contains", "exact", "prefix"})
VALID_ACTIONS = frozenset({"allow", "block", "decoy"})
VALID_MODES = frozenset({"bypass", "observe", "standard", "strict"})

_HEADER_NAME_RE = re.compile(r"^[a-z0-9-]+$")
_RULE_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{3,48}$")
_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _normalize_path(raw: str) -> str | None:
    path = (raw or "").strip()
    if not path or not path.startswith("/") or ".." in path:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        return None
    path = path.split("?", 1)[0].split("#", 1)[0]
    if len(path) > 1:
        path = path.rstrip("/")
    return path or "/"


def _slugify(value: str) -> str:
    slug = _SLUG_RE.sub("_", value.lower()).strip("_")
    return (slug[:20] or "pack").strip("_")


def _parse_int_bounded(raw: Any, lo: int = 1, hi: int = 10000) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = int(raw)
    except (ValueError, TypeError):
        return None
    return val if lo <= val <= hi else None


def _validate_rule(raw: Any, slug: str, idx: int) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    name = str(raw.get("name", "")).strip()[:80]
    field = str(raw.get("field", "")).strip().lower()
    match_type = str(raw.get("match_type", "contains")).strip().lower()
    action = str(raw.get("action", "")).strip().lower()
    pattern = str(raw.get("pattern", "")).strip()[:256]
    if (
        not name
        or not pattern
        or field not in VALID_FIELDS
        or match_type not in VALID_MATCH_TYPES
        or action not in VALID_ACTIONS
    ):
        return None
    header_name = ""
    if field == "header":
        header_name = str(raw.get("header_name", "")).strip().lower()
        if not header_name or not _HEADER_NAME_RE.fullmatch(header_name):
            return None
    elif field == "method":
        pattern = pattern.upper()
        if not pattern.isalpha() or len(pattern) > 16:
            return None
    elif field == "path" and match_type in ("exact", "prefix") and pattern.startswith("/"):
        norm = _normalize_path(pattern)
        if norm is None:
            return None
        pattern = norm

    raw_id = str(raw.get("id", "")).strip()
    rule_id = raw_id if _RULE_ID_RE.fullmatch(raw_id) else f"pack_{slug}_{idx}"
    raw_order = raw.get("order")
    order_val = (
        raw_order
        if isinstance(raw_order, int) and not isinstance(raw_order, bool) and 1 <= raw_order <= 1000
        else idx
    )
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return {
        "id": rule_id,
        "order": order_val,
        "name": name,
        "field": field,
        "header_name": header_name,
        "match_type": match_type,
        "pattern": pattern,
        "action": action,
        "enabled": bool(raw.get("enabled", True)),
        "note": str(raw.get("note", "")).strip()[:200],
        "created_at": now_iso,
        "created_by": f"pack:{slug}",
    }


def _validate_policy(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    prefix = _normalize_path(str(raw.get("path_prefix", "")))
    mode = str(raw.get("mode", "standard")).strip().lower()
    if prefix is None or mode not in VALID_MODES:
        return None
    if prefix == "/" and mode == "bypass":
        return None
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return {
        "path_prefix": prefix,
        "mode": mode,
        "note": str(raw.get("note", "")).strip()[:200],
        "rate_limit_rpm": _parse_int_bounded(raw.get("rate_limit_rpm")),
        "rate_limit_burst": _parse_int_bounded(raw.get("rate_limit_burst")),
        "updated_at": now_iso,
    }


def _validate_doc(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    doc_id = str(raw.get("id", "")).strip()[:80]
    title = str(raw.get("title", "")).strip()[:160]
    content = str(raw.get("content", "")).strip()[:4000]
    if not doc_id or not title or not content:
        return None
    return {
        "id": doc_id,
        "mitre_id": str(raw.get("mitre_id", "")).strip()[:32],
        "category": str(raw.get("category", "custom_pack")).strip()[:48],
        "title": title,
        "content": content,
        "recommended_action": str(raw.get("recommended_action", "ALERT_ONLY")).strip()[:32],
    }


def load_packs_from_dir(packs_dir: str | Path) -> dict[str, Any]:
    """Load and validate external JSON detection packs (fail-open on missing/bad files)."""
    empty: dict[str, Any] = {
        "packs_loaded": 0,
        "custom_rules": [],
        "canaries": [],
        "route_policies": [],
        "knowledge_docs": [],
    }
    if not packs_dir:
        return empty
    root = Path(packs_dir)
    if not root.exists() or not root.is_dir():
        return empty

    rules: list[dict[str, Any]] = []
    policies: list[dict[str, Any]] = []
    canaries: list[str] = []
    seen_canaries: set[str] = set()
    docs: list[dict[str, Any]] = []
    packs_loaded = 0

    for pack_path in sorted(root.glob("*.json")):
        if not pack_path.is_file():
            continue
        try:
            data = json.loads(pack_path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning("Skipping invalid pack file '%s' (fail-open): %s", pack_path.name, exc)
            continue
        if not isinstance(data, dict):
            logger.warning("Skipping non-object pack file '%s' (fail-open)", pack_path.name)
            continue

        slug = _slugify(str(data.get("name") or pack_path.stem))
        packs_loaded += 1

        for idx, raw_rule in enumerate(data.get("custom_rules") or [], start=1):
            if len(rules) >= MAX_PACK_RULES:
                break
            validated = _validate_rule(raw_rule, slug, idx)
            if validated is not None:
                rules.append(validated)

        for raw_pol in data.get("route_policies") or []:
            if len(policies) >= MAX_PACK_POLICIES:
                break
            validated_pol = _validate_policy(raw_pol)
            if validated_pol is not None:
                policies.append(validated_pol)

        for raw_canary in data.get("canaries") or []:
            if len(canaries) >= MAX_PACK_CANARIES:
                break
            if not isinstance(raw_canary, str):
                continue
            norm = _normalize_path(raw_canary)
            if norm is None or norm == "/" or norm.lower() == "/guard/health":
                continue
            if norm not in seen_canaries:
                seen_canaries.add(norm)
                canaries.append(norm)

        for raw_doc in data.get("knowledge_docs") or []:
            if len(docs) >= MAX_PACK_DOCS:
                break
            validated_doc = _validate_doc(raw_doc)
            if validated_doc is not None:
                docs.append(validated_doc)

    return {
        "packs_loaded": packs_loaded,
        "custom_rules": rules,
        "canaries": canaries,
        "route_policies": policies,
        "knowledge_docs": docs,
    }


async def apply_packs_to_redis(
    client: Any,
    packs_dir: str | Path,
    *,
    custom_rules_key: str,
    route_policies_key: str,
    canary_paths_key: str,
) -> dict[str, int]:
    """Idempotently seed pack rules, policies, and canaries without overwriting operator edits."""
    loaded = load_packs_from_dir(packs_dir)
    counts = {
        "packs_loaded": int(loaded["packs_loaded"]),
        "rules_added": 0,
        "policies_added": 0,
        "canaries_added": 0,
    }
    if client is None or loaded["packs_loaded"] == 0:
        return counts

    hget_fn = getattr(client, "hget", None)
    hset_fn = getattr(client, "hset", None)
    sadd_fn = getattr(client, "sadd", None)

    if callable(hset_fn):
        for rule in loaded["custom_rules"]:
            rid = str(rule["id"])
            if callable(hget_fn) and await hget_fn(custom_rules_key, rid) is not None:
                continue
            await hset_fn(custom_rules_key, rid, json.dumps(rule, ensure_ascii=False))
            counts["rules_added"] += 1

        for pol in loaded["route_policies"]:
            prefix = str(pol["path_prefix"])
            if callable(hget_fn) and await hget_fn(route_policies_key, prefix) is not None:
                continue
            await hset_fn(route_policies_key, prefix, json.dumps(pol, ensure_ascii=False))
            counts["policies_added"] += 1

    if callable(sadd_fn):
        for path in loaded["canaries"]:
            res = await sadd_fn(canary_paths_key, path)
            if res:
                counts["canaries_added"] += 1

    return counts
