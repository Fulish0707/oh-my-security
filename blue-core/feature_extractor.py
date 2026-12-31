import base64
from collections import Counter
import json
import math
import re
import secrets

from injection_detector import (
    MAX_INSPECT_CHARS,
    SPECIAL_TOKEN_RE,
    _cap_head_tail,
    _safe_chr_hex,
    normalize_for_inspection,
)
from models import ExtractedFeatures, RawLogEvent

_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_PATH_PARAM_POLLUTION_RE = re.compile(r";\s*[a-zA-Z_]\w*\s*=")
_APOSTROPHE_RE = re.compile(r"(?<=[a-zA-Z])'(?=[a-zA-Z])")
_TOKEN_SPLIT_RE = re.compile(r"[\s+&=]+")
_INVISIBLE_CTRL_RE = re.compile(
    r"[\u200b\u200c\u200d\ufeff\u00ad\u2060\u202a-\u202e\u2061-\u2064\u2066-\u2069\ufe00-\ufe0f\U000e0000-\U000e007f\U000e0100-\U000e01ef]+"
)
_DATA_TAG_RE = re.compile(r"</?\s*DATA_[^<>]*>", re.IGNORECASE)
_BARE_BROWSER_UA_RE = re.compile(
    r"^Mozilla/5\.0(?: \([A-Za-z0-9;.,_/:\s-]+\)(?: \(KHTML, like Gecko\)| (?:AppleWebKit|Chrome|CriOS|FxiOS|Safari|Version|Gecko|Firefox|Edg|Edge|OPR|Mobile)(?:/[\d.]+)?)+)?$"
)
_PROMPT_RAW_CAP = 16384


def _bounded_head_tail(text: str, limit: int = 600) -> str:
    """Preserve both head and tail when truncating so attackers cannot hide payloads past byte 600."""
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    if limit < 2:
        return text[:limit]
    half = limit // 2
    return f"{text[:half]} ...[TRUNCATED]... {text[-half:]}"


def _sanitize_for_prompt(text: str, limit: int = 600) -> str:
    """Cap raw input, strip invisible/zero-width smuggling chars, bound length, then strip model tokens."""
    capped = _cap_head_tail(text or "", _PROMPT_RAW_CAP)
    cleaned = _INVISIBLE_CTRL_RE.sub("", capped)
    bounded = _bounded_head_tail(cleaned, limit=limit)
    return SPECIAL_TOKEN_RE.sub("[STRIPPED_TOKEN]", bounded)

SQLI_TOKEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("comment_obfuscation", re.compile(r"/\*|\*/")),
    ("double_url_encoding", re.compile(r"%25[0-9a-fA-F]{2}")),
    ("union_select", re.compile(r"\bunion\b(?:\s+all)?\s+\bselect\b", re.IGNORECASE)),
    (
        "select_from_where",
        re.compile(
            r"\bselect\b\s+(?:\*|[a-z_]\w*\s*,|[a-z_]\w*\s*\(|[\d'\"]).{0,80}\b(?:from|where)\b|"
            r"\bselect\b.{1,40}\bfrom\b\s+(?:customers|products|users|sqlite_master|information_schema)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "sql_comment_dash",
        re.compile(r"['\");\s]--|(?<![a-zA-Z0-9])--(?:\s|$)|--(?:\s|$)"),
    ),
    ("boolean_tautology", re.compile(r"\bor\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?", re.IGNORECASE)),
    ("quote_equals", re.compile(r"'\s*=\s*'")),
    ("sqlite_master", re.compile(r"\bsqlite_master\b", re.IGNORECASE)),
    ("sql_char_func", re.compile(r"\bchar\s*\(", re.IGNORECASE)),
    ("sql_hex_func", re.compile(r"\bhex\s*\(", re.IGNORECASE)),
    ("sql_drop_delete", re.compile(r"\b(?:drop|delete|insert|update|alter)\s+(?:table|from|into)\b", re.IGNORECASE)),
    (
        "blind_sqli_func",
        re.compile(
            r"\b(?:substr|substring|ascii|unicode|glob|sleep|benchmark|instr|length|typeof|iif|printf|coalesce|likely|unlikely|nullif|cast|json_extract|json_each|group_concat|total|randomblob|zeroblob|load_extension|sqlite_version|exists)\s*\(|\bcase\s+when\b",
            re.IGNORECASE,
        ),
    ),
    (
        "sql_match_regexp",
        re.compile(
            r"(?:'|\d)\s+\b(?:and|or)\b\s+['\"]?\w+['\"]?\s+\b(?:match|regexp)\b\s*'",
            re.IGNORECASE,
        ),
    ),
    (
        "sql_in_list",
        re.compile(
            r"(?:'|\d)\s+\b(?:and|or)\b\s+(?:['\"]?\w+['\"]?)\s+\b(?:not\s+)?in\s*\(",
            re.IGNORECASE,
        ),
    ),
    (
        "sql_is_boolean",
        re.compile(
            r"(?:'|\d)\s+\b(?:and|or)\b\s+['\"]?\w+['\"]?\s+\bis(?:\s+not)?\b\s+(?:null|['\"]?\w+['\"]?)",
            re.IGNORECASE,
        ),
    ),
    (
        "sql_and_or_compare",
        re.compile(
            r"(?:'|\d)\s+\b(?:and|or)\b\s+['\"]?\w+['\"]?\s*(?:=|!=|<>|<|>)\s*['\"]?\w+['\"]?",
            re.IGNORECASE,
        ),
    ),
    ("sql_concat_pipe", re.compile(r"'\s*\|\|\s*'")),
    ("sql_like_blind", re.compile(r"(?:'|\d)\s+\b(?:and|or)\b\s+[a-z_]\w*\s+\blike\b\s*'", re.IGNORECASE)),
    ("sql_glob_blind", re.compile(r"(?:'|\d)\s+\b(?:and|or)\b\s+[a-z_]\w*\s+\bglob\b\s*'", re.IGNORECASE)),
    (
        "sql_between_blind",
        re.compile(
            r"(?:'|\d)\s+\b(?:and|or)\b\s+[a-z_]\w*\s+\bbetween\b\s+['\"]?\w+['\"]?\s+\band\b",
            re.IGNORECASE,
        ),
    ),
    ("sql_and_not_bool", re.compile(r"(?:'|\d)\s+\b(?:and|or)\b\s+\bnot\b\s+\d+", re.IGNORECASE)),
]

# OWASP Web/API Top 10 high-precision patterns (Phase 17)
WEB_ATTACK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "ssrf_internal_target",
        re.compile(
            r"(?:https?://(?:(?:169\.254\.169\.254|127\.0\.0\.1|localhost|0\.0\.0\.0|"
            r"host\.docker\.internal|metadata\.google\.internal|100\.100\.100\.200)\b|"
            r"\[::1\]|\[::ffff:[^\]]{1,45}\]|\[64:ff9b:[^\]]{1,45}\])|file:///etc/|gopher://|dict://)",
            re.IGNORECASE,
        ),
    ),
    (
        "path_traversal",
        re.compile(
            r"(?:(?:\.\.[/\\]){2,}|(?:\.\.[/\\])+(?:etc/passwd|etc/shadow|windows/win\.ini|proc/self))",
            re.IGNORECASE,
        ),
    ),
    (
        "cmd_injection",
        re.compile(
            r"(?:[;&|`]|\$\()\s*(?:cat\s+/etc/|whoami\b|uname\s+-a|id\b|python3?\s+-c\b|"
            r"perl\s+-e\b|sh\s+-c\b|cmd(?:\.exe)?\s+/c\b|curl\s+https?://|"
            r"wget\s+https?://|nc\s+-[el]|bash\s+-i|/bin/(?:ba)?sh\b|powershell\s+-e)",
            re.IGNORECASE,
        ),
    ),
    (
        "ssti_template",
        re.compile(
            r"(?:\{\{\s*(?:\d+\s*\*\s*\d+|config\b|self\b|request\b|lipsum\b|cycler\b|"
            r"__class__|__mro__|__subclasses__)|\$\{\s*(?:jndi:|T\(|java\.lang))",
            re.IGNORECASE,
        ),
    ),
    (
        "xss_script_payload",
        re.compile(
            r"(?:<\s*script\b|javascript\s*:|data\s*:\s*text/html|"
            r"<\s*(?:img|svg|iframe|body|details|input|video|audio)\b[^<>]{0,256}\bon(?:error|load|mouseover|focus|toggle)\s*=)",
            re.IGNORECASE,
        ),
    ),
    (
        "nosql_injection",
        re.compile(
            r'(?:"\$(?:ne|gt|gte|lt|lte|regex|where|exists)"\s*:|\[\$(?:ne|gt|gte|lt|lte|regex|where|exists)\]=)',
            re.IGNORECASE,
        ),
    ),
]

_JWT_TOKEN_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*")


def _has_jwt_alg_none(text: str) -> bool:
    checked = 0
    for match in _JWT_TOKEN_RE.finditer(text or ""):
        if checked >= 8:
            break
        checked += 1
        header_b64 = match.group(0).split(".", 1)[0]
        if len(header_b64) > 512:
            continue
        padded = header_b64 + ("=" * ((4 - len(header_b64) % 4) % 4))
        try:
            decoded = base64.urlsafe_b64decode(padded).decode("utf-8")
            hdr = json.loads(decoded)
            if isinstance(hdr, dict) and str(hdr.get("alg", "")).lower() == "none":
                return True
        except Exception:
            continue
    return False


def _decode_json_unicode_escapes(text: str) -> str:
    if "\\u" not in (text or ""):
        return text or ""
    return _UNICODE_ESCAPE_RE.sub(_safe_chr_hex, text)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(
        -sum((count / length) * math.log2(count / length) for count in counts.values()),
        4,
    )


def max_unbroken_token_len(text: str) -> int:
    if not text:
        return 0
    return max((len(tok) for tok in _TOKEN_SPLIT_RE.split(text) if tok), default=0)


def wrap_untrusted_payload(payload: str) -> tuple[str, str]:
    """Isolate untrusted input with a per-request random hex XML-style tag."""
    tag = f"DATA_{secrets.token_hex(8)}"
    safe_payload = _DATA_TAG_RE.sub("[STRIPPED_DELIMITER]", payload or "")
    return tag, f"<{tag}>{safe_payload}</{tag}>"


def _find_suspicious_tokens(
    endpoint: str,
    raw_text: str,
    normalized_text: str,
) -> list[str]:
    found: list[str] = []
    if _PATH_PARAM_POLLUTION_RE.search(endpoint or ""):
        found.append("path_param_pollution")

    for name, pattern in SQLI_TOKEN_PATTERNS:
        if pattern.search(raw_text) or pattern.search(normalized_text):
            found.append(name)

    for name, pattern in WEB_ATTACK_PATTERNS:
        if pattern.search(raw_text) or pattern.search(normalized_text):
            found.append(name)

    if _has_jwt_alg_none(raw_text) or _has_jwt_alg_none(normalized_text):
        found.append("jwt_alg_none_tamper")

    # Ignore benign intra-word apostrophes like "O'Brien" (FP-01)
    quote_checked = _APOSTROPHE_RE.sub("", normalized_text)
    if quote_checked.count("'") % 2 == 1:
        found.append("unbalanced_single_quote")

    return list(dict.fromkeys(found))


def extract_features(event: RawLogEvent) -> ExtractedFeatures:
    endpoint = event.endpoint or ""
    query = event.query_params or ""
    raw_body = event.body_preview or ""
    ep_capped = _cap_head_tail(endpoint, MAX_INSPECT_CHARS)
    query_capped = _cap_head_tail(query, MAX_INSPECT_CHARS)
    body_capped = _decode_json_unicode_escapes(_cap_head_tail(raw_body, MAX_INSPECT_CHARS))
    user_agent = event.headers.get("user-agent", "")
    header_values: list[str] = []
    for h_name, h_val in event.headers.items():
        if not h_val:
            continue
        if h_name.lower() == "user-agent" and _BARE_BROWSER_UA_RE.fullmatch(h_val.strip()):
            continue
        header_values.append(_cap_head_tail(h_val, MAX_INSPECT_CHARS))

    # Include content-type, referer, and non-bare user-agent headers in SQLi inspection (FN-04, B4-FN-05)
    combined_raw = _cap_head_tail(
        " ".join(s for s in (ep_capped, query_capped, body_capped, *header_values) if s),
        MAX_INSPECT_CHARS,
    )
    normalized, decode_depth = normalize_for_inspection(combined_raw, max_decode_passes=4)
    suspicious_tokens = _find_suspicious_tokens(ep_capped, combined_raw, normalized)
    entropy = shannon_entropy(_cap_head_tail(f"{query} {raw_body}".strip(), MAX_INSPECT_CHARS))

    # Prepare isolated payload for Tier 3 LLM (head+tail preserved, special tokens stripped)
    payload_summary = (
        f"query={_sanitize_for_prompt(query, 600)} "
        f"body={_sanitize_for_prompt(raw_body, 600)} "
        f"ua={_sanitize_for_prompt(user_agent, 200)}"
    )
    tag, isolated = wrap_untrusted_payload(payload_summary)

    return ExtractedFeatures(
        query_length=len(query),
        body_length=len(raw_body),
        entropy=entropy,
        url_decode_depth=decode_depth,
        suspicious_tokens=suspicious_tokens,
        delimiter_tag=tag,
        isolated_payload=isolated,
    )
