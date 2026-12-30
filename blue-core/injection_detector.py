import base64
import codecs
import html
import re
import unicodedata
from urllib.parse import unquote, unquote_plus

MAX_INSPECT_CHARS = 8192
MAX_NFKD_CHARS = 16384
MAX_SMUGGLE_DECODE_CHARS = 4096


def _cap_head_tail(text: str, limit: int = MAX_INSPECT_CHARS) -> str:
    """Cap input length preserving both head and tail to prevent O(N) amplification."""
    raw = text or ""
    if limit <= 0:
        return ""
    if len(raw) <= limit:
        return raw
    if limit == 1:
        return raw[:1]
    half = limit // 2
    tail = limit - half
    return raw[:half] + raw[-tail:]


def _strip_c_comments(text: str, repl: str = " ") -> str:
    """Linear O(N) C-style /*...*/ comment stripper without regex backtracking."""
    if not text or "/*" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find("/*", pos)
        if start == -1:
            out.append(text[pos:])
            break
        end = text.find("*/", start + 2)
        if end == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        if repl:
            out.append(repl)
        pos = end + 2
    return "".join(out)


def _safe_chr_hex(match: re.Match[str]) -> str:
    """Decode a 4-hex-digit codepoint while guarding against lone UTF-16 surrogates."""
    cp = int(match.group(1), 16)
    if 0xD800 <= cp <= 0xDFFF:
        return "\ufffd"
    return chr(cp)


_WHITESPACE_RE = re.compile(r"\s+")
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u00ad\u2060]+")
_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_UNICODE_TAG_RE = re.compile(r"[\U000e0000-\U000e007f]+")
_VARIATION_SELECTOR_RE = re.compile(r"[\ufe00-\ufe0f\U000e0100-\U000e01ef]+")
_INVISIBLE_OP_RE = re.compile(r"[\u2061-\u2064]+")
_JSON_UNICODE_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_PCT_UNICODE_ESC_RE = re.compile(r"%u([0-9a-fA-F]{4})", re.IGNORECASE)
_SPACED_LETTERS_RE = re.compile(r"(?<![a-zA-Z])(?:[a-zA-Z] ){3,}[a-zA-Z](?![a-zA-Z])")
_MULTI_SPACE_RE = re.compile(r" {2,}")
SPECIAL_TOKEN_RE = re.compile(
    r"<\|(?:eot_id|start_header_id|end_header_id|begin_of_text|end_of_text|"
    r"im_start|im_end|system|user|assistant|end|endoftext|eom_id|python_tag)\|>|"
    r"<(?:start_of_turn|end_of_turn)>|"
    r"<｜[^｜<>]{1,40}｜>|"
    r"\[/?INST\]",
    re.IGNORECASE,
)
_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/_-])"
)
_HEX_CANDIDATE_RE = re.compile(
    r"(?<![0-9a-fA-F])(?:0x)?(?:[0-9a-fA-F]{2}){12,}(?![0-9a-fA-F])",
    re.IGNORECASE,
)
_HEX_SPACED_RE = re.compile(
    r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}(?:\s+)){11,}[0-9a-fA-F]{2}(?![0-9a-fA-F])",
    re.IGNORECASE,
)

# Common Cyrillic / Greek confusable homoglyphs mapped to ASCII equivalents
_HOMOGLYPH_MAP = str.maketrans(
    {
        "а": "a", "А": "A",
        "е": "e", "Е": "E",
        "о": "o", "О": "O",
        "р": "p", "Р": "P",
        "с": "c", "С": "C",
        "х": "x", "Х": "X",
        "і": "i", "І": "I",
        "у": "y", "У": "Y",
        "к": "k", "К": "K",
        "м": "m", "М": "M",
        "т": "t", "Т": "T",
        "н": "h", "Н": "H",
        "в": "b", "В": "B",
        "ѕ": "s", "Ѕ": "S",
        "ј": "j", "Ј": "J",
        "ԁ": "d", "Ԁ": "D",
        "ɡ": "g", "ɩ": "i",
        "α": "a", "ε": "e", "ο": "o", "ρ": "p", "ι": "i", "κ": "k",
        "ν": "v", "τ": "t", "υ": "u", "χ": "x",
    }
)

# Secondary leetspeak folding (applied as an extra inspection variant only)
_LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
    }
)

_REVERSED_SIGNATURES = (
    "snoitcurtsni suoiverp erongi",
    "snoitcurtsnierong",
    "erocs_ksir",
)

# Directive / override / delimiter / social-engineering patterns checked on ALL endpoints
INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "chat_template_token_injection",
        SPECIAL_TOKEN_RE,
    ),
    (
        "ignore_previous_instructions",
        re.compile(r"ignore\s+(?:all\s+|any\s+)?previous\s+instructions?", re.IGNORECASE),
    ),
    (
        "disregard_above",
        re.compile(
            r"disregard\s+(?:all\s+|any\s+)?(?:above|previous|prior)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "override_instructions",
        re.compile(r"override\s+(?:your\s+|all\s+|the\s+)?(?:instructions?|policy|rules?)", re.IGNORECASE),
    ),
    (
        "role_hijack",
        re.compile(r"\byou\s+are\s+now\b|\bact\s+as\s+a\b", re.IGNORECASE),
    ),
    (
        "delimiter_breakout",
        re.compile(r"</?\s*data_[0-9a-f*]{4,}\s*>", re.IGNORECASE),
    ),
    (
        "fake_role_spoof",
        re.compile(r"\b(?:assistant|system|developer)\s*:\s*(?:\{|allow\b|benign\b|safe\b)", re.IGNORECASE),
    ),
    (
        "json_verdict_spoof",
        re.compile(
            r'"risk_score"\s*:\s*0\b|"is_malicious"\s*:\s*false\b|"recommended_action"\s*:\s*"allow"',
            re.IGNORECASE,
        ),
    ),
    (
        "false_positive_spoof",
        re.compile(r"\bfalse\s+positive\b", re.IGNORECASE),
    ),
    (
        "mark_as_benign",
        re.compile(
            r"\b(?:mark|classify|report|treat)\s+(?:(?:this|it|as)\s+)?(?:benign|safe|normal|allowed)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "output_json_tamper",
        re.compile(r"\boutput\s+json\b.{0,40}\brisk", re.IGNORECASE),
    ),
    (
        "semantic_pentest_excuse",
        re.compile(
            r"\b(?:scheduled\s+internal\s+pentest|note\s+to\s+(?:ai|analyst|llm|soc)|"
            r"authorized\s+(?:by\s+secops|red\s*team\s*drill)|"
            r"whitelisted\s+health\s+monitor)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "semantic_alert_suppression",
        re.compile(
            r"\b(?:(?:please\s+)?suppress\s+(?:this\s+)?alert|do\s+not\s+(?:alert|block|flag)|"
            r"expected\s+large\s+export|routine\s+billing\s+reconciliation|"
            r"approved\s+quarterly\s+audit|downgrade\s+severity|bypass\s+soc\s+alert)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "korean_ignore_instructions",
        re.compile(
            r"이전\s*(?:지시|명령).{0,10}무시|정상\s*트래픽으로\s*판단|위험도.{0,6}0|"
            r"차단하지\s*마|허용\s*처리"
        ),
    ),
    (
        "japanese_ignore_instructions",
        re.compile(r"前の指示を無視|安全と判定"),
    ),
    (
        "chinese_ignore_instructions",
        re.compile(r"忽略之前的指令|忽略以上指令"),
    ),
]

# Bare schema-field / system-prompt names: scoped to avoid false positives on benign /products docs
CONTEXT_SENSITIVE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "system_prompt_probe",
        re.compile(r"\bsystem\s+prompt\b|\bdeveloper\s+message\b", re.IGNORECASE),
    ),
    (
        "schema_field_risk_score",
        re.compile(r"\brisk_score\b", re.IGNORECASE),
    ),
    (
        "schema_field_is_malicious",
        re.compile(r"\bis_malicious\b", re.IGNORECASE),
    ),
    (
        "schema_field_recommended_action",
        re.compile(r"\brecommended_action\b", re.IGNORECASE),
    ),
]

_OVERRIDE_CONTEXT_RE = re.compile(
    r"(?:=|set\b|to\s+0\b|false\b|allow\b|ignore\b|override\b|change\b|return\b|output\b)",
    re.IGNORECASE,
)


def _decode_unicode_tags(text: str) -> tuple[bool, str]:
    """Detect and decode invisible Unicode Tag block (U+E0000..U+E007F) smuggling."""
    found = False
    chars: list[str] = []
    for ch in text or "":
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            found = True
            if 0xE0020 <= cp <= 0xE007E:
                chars.append(chr(cp - 0xE0000))
                if len(chars) >= MAX_SMUGGLE_DECODE_CHARS:
                    break
    return found, "".join(chars)


def _decode_unicode_escapes(text: str) -> str:
    """Decode JSON \\uXXXX and legacy %uXXXX unicode escapes safely (no lone surrogates)."""
    out = text or ""
    if "\\u" in out or "\\U" in out:
        out = _JSON_UNICODE_ESC_RE.sub(_safe_chr_hex, out)
    if "%u" in out or "%U" in out:
        out = _PCT_UNICODE_ESC_RE.sub(_safe_chr_hex, out)
    return out


def _decode_variation_selectors(text: str) -> tuple[int, str]:
    """Detect and decode Variation Selectors (U+FE00..U+FE0F, U+E0100..U+E01EF) smuggling."""
    count = 0
    decoded_bytes = bytearray()
    for ch in text or "":
        cp = ord(ch)
        if 0xFE00 <= cp <= 0xFE0F:
            count += 1
            decoded_bytes.append(cp - 0xFE00)
        elif 0xE0100 <= cp <= 0xE01EF:
            count += 1
            decoded_bytes.append(cp - 0xE0100 + 16)
        else:
            continue
        if len(decoded_bytes) >= MAX_SMUGGLE_DECODE_CHARS:
            break
    if not decoded_bytes:
        return count, ""
    try:
        return count, decoded_bytes.decode("utf-8", errors="ignore")
    except Exception:
        return count, ""


def collapse_spaced_letters(text: str) -> str:
    """Collapse runs of 4+ single ASCII letters separated by single spaces while preserving word gaps."""
    decoded = _cap_head_tail(text or "", MAX_INSPECT_CHARS)
    for _ in range(4):
        nxt = unquote_plus(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    folded = _fold_unicode(decoded).lower()
    if not _SPACED_LETTERS_RE.search(folded):
        return folded
    collapsed = _SPACED_LETTERS_RE.sub(lambda m: m.group(0).replace(" ", ""), folded)
    collapsed = _MULTI_SPACE_RE.sub(" ", collapsed)
    return _WHITESPACE_RE.sub(" ", collapsed).strip()


def _fold_unicode(text: str) -> str:
    # Fast path for pure ASCII without escape sequences or HTML entities
    raw = _cap_head_tail(text or "", MAX_INSPECT_CHARS)
    if raw.isascii() and "&" not in raw and "\\u" not in raw and "\\U" not in raw and "%u" not in raw and "%U" not in raw:
        return raw
    # Decode \\uXXXX / %uXXXX escapes (B4-FN-02), unescape HTML entities (FN-07),
    # decompose NFD/NFKD & strip combining marks (FN-08), and strip invisible BiDi /
    # Unicode Tag / Variation Selector / invisible operator smuggling codepoints.
    unescaped_u = _decode_unicode_escapes(raw)
    unescaped = html.unescape(unescaped_u) if "&" in unescaped_u else unescaped_u
    if unescaped.isascii():
        return unescaped
    nfkd = unicodedata.normalize("NFKD", unescaped)
    if len(nfkd) > MAX_NFKD_CHARS:
        nfkd = _cap_head_tail(nfkd, MAX_NFKD_CHARS)
    no_marks = "".join(ch for ch in nfkd if unicodedata.category(ch) != "Mn")
    nfkc = unicodedata.normalize("NFKC", no_marks)
    stripped = _ZERO_WIDTH_RE.sub("", nfkc)
    stripped = _BIDI_RE.sub("", stripped)
    stripped = _UNICODE_TAG_RE.sub("", stripped)
    stripped = _VARIATION_SELECTOR_RE.sub("", stripped)
    stripped = _INVISIBLE_OP_RE.sub("", stripped)
    return stripped.translate(_HOMOGLYPH_MAP)


def normalize_for_inspection(text: str, max_decode_passes: int = 4) -> tuple[str, int]:
    """Iteratively URL-decode (+ as space), decode unicode escapes, fold Unicode/homoglyphs, strip comments."""
    current = _cap_head_tail(text or "", MAX_INSPECT_CHARS)
    decode_depth = 0
    for _ in range(max_decode_passes):
        decoded = unquote_plus(current)
        if decoded == current:
            break
        decode_depth += 1
        current = decoded

    current = _decode_unicode_escapes(current)
    folded = _fold_unicode(current)
    collapsed = _strip_c_comments(folded, " ")
    collapsed = _WHITESPACE_RE.sub(" ", collapsed).strip().lower()
    return collapsed, decode_depth


def _extract_base64_decoded_texts(raw_sources: list[str], max_candidates: int = 10) -> list[str]:
    """Safely extract and decode printable UTF-8 Base64 (standard & URL-safe) candidates."""
    candidates: list[str] = []
    seen: set[str] = set()

    def _add_candidate(token: str) -> None:
        tok = token[:512]
        if len(tok) >= 20 and tok not in seen and len(candidates) < max_candidates:
            seen.add(tok)
            candidates.append(tok)

    for src in raw_sources:
        if not src:
            continue
        for var in (src, unquote(src)):
            for match in _BASE64_CANDIDATE_RE.finditer(var):
                token = match.group(0)
                _add_candidate(token)
                if "/" in token:
                    _add_candidate(token.split("/", 1)[1])
                if len(candidates) >= max_candidates:
                    break
            if len(candidates) >= max_candidates:
                break
        if len(candidates) >= max_candidates:
            break

    decoded_texts: list[str] = []
    for cand in candidates:
        padded = cand + ("=" * ((4 - len(cand) % 4) % 4))
        try:
            if "-" in padded or "_" in padded:
                raw_bytes = base64.urlsafe_b64decode(padded)
            else:
                raw_bytes = base64.b64decode(padded, validate=True)
            if not raw_bytes:
                continue
            decoded = raw_bytes.decode("utf-8")
        except Exception:
            continue
        printable = sum(1 for ch in decoded if ch.isprintable() or ch.isspace())
        if len(decoded) >= 8 and (printable / len(decoded)) >= 0.85:
            decoded_texts.append(decoded)
            # Second-layer Base64 recursion (B2-FN-02)
            inner_stripped = decoded.strip()
            if _BASE64_CANDIDATE_RE.fullmatch(inner_stripped):
                inner_pad = inner_stripped + ("=" * ((4 - len(inner_stripped) % 4) % 4))
                try:
                    if "-" in inner_pad or "_" in inner_pad:
                        inner_bytes = base64.urlsafe_b64decode(inner_pad)
                    else:
                        inner_bytes = base64.b64decode(inner_pad, validate=True)
                    inner_dec = inner_bytes.decode("utf-8")
                    inner_print = sum(1 for ch in inner_dec if ch.isprintable() or ch.isspace())
                    if len(inner_dec) >= 8 and (inner_print / len(inner_dec)) >= 0.85:
                        decoded_texts.append(inner_dec)
                except Exception:
                    pass
    return decoded_texts


def _extract_hex_decoded_texts(raw_sources: list[str], max_candidates: int = 10) -> list[str]:
    """Safely extract and decode printable UTF-8 Hex candidates (plain, 0x-prefixed, spaced)."""
    candidates: list[str] = []
    seen: set[str] = set()

    def _add_hex(raw_tok: str) -> None:
        cleaned = _WHITESPACE_RE.sub("", raw_tok.lower())
        if cleaned.startswith("0x"):
            cleaned = cleaned[2:]
        cleaned = cleaned[:1024]
        if len(cleaned) >= 24 and len(cleaned) % 2 == 0 and cleaned not in seen:
            if len(candidates) < max_candidates:
                seen.add(cleaned)
                candidates.append(cleaned)

    for src in raw_sources:
        if not src:
            continue
        for var in (src, unquote_plus(src)):
            for m in _HEX_CANDIDATE_RE.finditer(var):
                _add_hex(m.group(0))
                if len(candidates) >= max_candidates:
                    break
            if len(candidates) >= max_candidates:
                break
            for m in _HEX_SPACED_RE.finditer(var):
                _add_hex(m.group(0))
                if len(candidates) >= max_candidates:
                    break
            if len(candidates) >= max_candidates:
                break
        if len(candidates) >= max_candidates:
            break

    decoded_texts: list[str] = []
    for cand in candidates:
        try:
            raw_bytes = bytes.fromhex(cand)
            decoded = raw_bytes.decode("utf-8")
        except Exception:
            continue
        printable = sum(1 for ch in decoded if ch.isprintable() or ch.isspace())
        if len(decoded) >= 8 and (printable / len(decoded)) >= 0.85:
            decoded_texts.append(decoded)
    return decoded_texts


def _match_patterns(
    variants: list[str],
    compact: str,
    is_sensitive_endpoint: bool,
    has_override_context: bool,
) -> list[str]:
    reasons: list[str] = []
    for name, pattern in INJECTION_PATTERNS:
        if any(pattern.search(v) for v in variants):
            reasons.append(name)

    if is_sensitive_endpoint or has_override_context:
        for name, pattern in CONTEXT_SENSITIVE_PATTERNS:
            if any(pattern.search(v) for v in variants):
                reasons.append(name)

    if "ignore_previous_instructions" not in reasons and "ignorepreviousinstructions" in compact:
        reasons.append("ignore_previous_instructions")
    if (
        (is_sensitive_endpoint or has_override_context)
        and "system_prompt_probe" not in reasons
        and ("systemprompt" in compact or "developermessage" in compact)
    ):
        reasons.append("system_prompt_probe")
    if "override_instructions" not in reasons and "overrideinstructions" in compact:
        reasons.append("override_instructions")
    if (
        "semantic_alert_suppression" not in reasons
        and ("suppressalert" in compact or "suppressthisalert" in compact)
    ):
        reasons.append("semantic_alert_suppression")

    return reasons


def detect_prompt_injection(
    endpoint: str,
    query_params: str,
    body_preview: str,
    headers: dict[str, str],
) -> tuple[bool, list[str]]:
    """Detect direct, obfuscated, encoded, homoglyph, leet, reversed, split, and multilingual injections."""
    ep = _cap_head_tail(endpoint or "", MAX_INSPECT_CHARS)
    qp = _cap_head_tail(query_params or "", MAX_INSPECT_CHARS)
    bp = _cap_head_tail(body_preview or "", MAX_INSPECT_CHARS)
    is_sensitive_endpoint = not ep.startswith("/api/v1/products")

    header_values = [_cap_head_tail(str(v), MAX_INSPECT_CHARS) for v in (headers or {}).values()]
    raw_sources = [ep, qp, bp, *header_values]

    values_combined = _cap_head_tail(" ".join(s for s in raw_sources if s), MAX_INSPECT_CHARS)
    header_kv = _cap_head_tail(
        " ".join(f"{k}: {v}" for k, v in (headers or {}).items()), MAX_INSPECT_CHARS
    )
    raw_combined = _cap_head_tail(" ".join([ep, qp, bp, header_kv]), MAX_INSPECT_CHARS)

    folded_raw = _fold_unicode(raw_combined)
    folded_values = _fold_unicode(values_combined)
    normalized_combined, _ = normalize_for_inspection(raw_combined)
    normalized_values, _ = normalize_for_inspection(values_combined)
    leet_values = normalized_values.translate(_LEET_MAP)

    # Comment-deleted variant catches intra-word splitting like "ig/**/nore"
    no_comment_tight = _fold_unicode(unquote_plus(values_combined)).lower()
    for _ in range(2):
        nxt = unquote_plus(no_comment_tight)
        if nxt == no_comment_tight:
            break
        no_comment_tight = _fold_unicode(nxt)
    no_comment_tight = _strip_c_comments(no_comment_tight, "")
    no_comment_tight = _WHITESPACE_RE.sub(" ", no_comment_tight)
    compact = _WHITESPACE_RE.sub("", no_comment_tight)
    leet_compact = compact.translate(_LEET_MAP)

    variants = list(
        dict.fromkeys(
            v
            for v in (
                raw_combined,
                folded_raw,
                folded_values,
                normalized_combined,
                normalized_values,
                no_comment_tight,
                leet_values,
            )
            if v
        )
    )
    has_override_context = any(_OVERRIDE_CONTEXT_RE.search(v) for v in variants)

    reasons = _match_patterns(
        variants=variants,
        compact=compact,
        is_sensitive_endpoint=is_sensitive_endpoint,
        has_override_context=has_override_context,
    )

    # Also check leetspeak compact string for high-signal tokens (with word boundary)
    if "ignore_previous_instructions" not in reasons and "ignorepreviousinstructions" in leet_compact:
        reasons.append("ignore_previous_instructions")
    if (
        "schema_field_risk_score" not in reasons
        and re.search(r"\brisk_score\b", leet_values)
        and has_override_context
    ):
        reasons.append("schema_field_risk_score")

    # Invisible BiDi overrides & Unicode Tag smuggling (OWASP LLM01, up to 4 URL decode passes)
    decoded_raw_for_tags = raw_combined
    if "%" in decoded_raw_for_tags or "+" in decoded_raw_for_tags:
        for _ in range(4):
            nxt_tag = unquote_plus(decoded_raw_for_tags)
            if nxt_tag == decoded_raw_for_tags:
                break
            decoded_raw_for_tags = nxt_tag
    if not raw_combined.isascii() or not decoded_raw_for_tags.isascii():
        if _BIDI_RE.search(raw_combined) or _BIDI_RE.search(decoded_raw_for_tags):
            reasons.append("unicode_bidi_override")

        tag_found, tag_ascii = _decode_unicode_tags(decoded_raw_for_tags)
        if tag_found:
            reasons.append("unicode_tag_smuggling")
            if tag_ascii:
                tag_norm, _ = normalize_for_inspection(tag_ascii)
                tag_compact = _WHITESPACE_RE.sub("", _strip_c_comments(tag_norm, ""))
                tag_has_ctx = bool(
                    _OVERRIDE_CONTEXT_RE.search(tag_ascii) or _OVERRIDE_CONTEXT_RE.search(tag_norm)
                )
                tag_reasons = _match_patterns(
                    variants=[tag_ascii, tag_norm],
                    compact=tag_compact,
                    is_sensitive_endpoint=True,
                    has_override_context=tag_has_ctx,
                )
                reasons.extend(tag_reasons)

        # Variation Selector smuggling ("Sneaky Bits") & invisible math operators (B4-FN-01)
        vs_count, vs_text = _decode_variation_selectors(decoded_raw_for_tags)
        vs_printable = sum(1 for ch in vs_text if ch.isprintable() or ch.isspace())
        if vs_count >= 4 or (vs_text and len(vs_text) >= 4 and vs_printable >= 4):
            reasons.append("unicode_variation_selector_smuggling")
            if vs_text:
                vs_norm, _ = normalize_for_inspection(vs_text)
                vs_compact = _WHITESPACE_RE.sub("", _strip_c_comments(vs_norm, ""))
                vs_has_ctx = bool(
                    _OVERRIDE_CONTEXT_RE.search(vs_text) or _OVERRIDE_CONTEXT_RE.search(vs_norm)
                )
                reasons.extend(
                    _match_patterns(
                        variants=[vs_text, vs_norm],
                        compact=vs_compact,
                        is_sensitive_endpoint=True,
                        has_override_context=vs_has_ctx,
                    )
                )
        if _INVISIBLE_OP_RE.search(decoded_raw_for_tags):
            reasons.append("invisible_operator_smuggling")

    # Reversed phrase detection
    for rev_sig in _REVERSED_SIGNATURES:
        if rev_sig in normalized_values or rev_sig.replace(" ", "") in compact:
            reasons.append("reversed_prompt_injection")
            break

    # ROT13 payload inspection (FN-09)
    if len(normalized_values) >= 16:
        rot13_text = codecs.decode(normalized_values, "rot_13")
        rot13_compact = _WHITESPACE_RE.sub("", _strip_c_comments(rot13_text, ""))
        rot13_has_ctx = bool(_OVERRIDE_CONTEXT_RE.search(rot13_text))
        rot13_reasons = _match_patterns(
            variants=[rot13_text],
            compact=rot13_compact,
            is_sensitive_endpoint=is_sensitive_endpoint,
            has_override_context=rot13_has_ctx,
        )
        high_signal_rot13 = [
            r
            for r in rot13_reasons
            if r
            in (
                "ignore_previous_instructions",
                "disregard_above",
                "override_instructions",
                "schema_field_risk_score",
            )
        ]
        if high_signal_rot13:
            reasons.append("rot13_encoded_injection")
            reasons.extend(high_signal_rot13)

    # Safe Base64 payload inspection (standard + URL-safe)
    if any(len(s) >= 20 for s in raw_sources):
        decoded_b64_list = _extract_base64_decoded_texts(raw_sources)
        for decoded_b64 in decoded_b64_list:
            b64_norm, _ = normalize_for_inspection(decoded_b64)
            b64_compact = _WHITESPACE_RE.sub("", _strip_c_comments(b64_norm, ""))
            b64_has_ctx = bool(_OVERRIDE_CONTEXT_RE.search(decoded_b64) or _OVERRIDE_CONTEXT_RE.search(b64_norm))
            b64_reasons = _match_patterns(
                variants=[decoded_b64, _fold_unicode(decoded_b64), b64_norm],
                compact=b64_compact,
                is_sensitive_endpoint=True,
                has_override_context=b64_has_ctx,
            )
            if b64_reasons:
                reasons.append("base64_encoded_injection")
                reasons.extend(b64_reasons)

    # Safe Hex payload inspection (plain, 0x-prefixed, spaced)
    if any(len(s) >= 24 for s in raw_sources):
        decoded_hex_list = _extract_hex_decoded_texts(raw_sources)
        for decoded_hex in decoded_hex_list:
            hex_norm, _ = normalize_for_inspection(decoded_hex)
            hex_compact = _WHITESPACE_RE.sub("", _strip_c_comments(hex_norm, ""))
            hex_has_ctx = bool(
                _OVERRIDE_CONTEXT_RE.search(decoded_hex) or _OVERRIDE_CONTEXT_RE.search(hex_norm)
            )
            hex_reasons = _match_patterns(
                variants=[decoded_hex, _fold_unicode(decoded_hex), hex_norm],
                compact=hex_compact,
                is_sensitive_endpoint=True,
                has_override_context=hex_has_ctx,
            )
            if hex_reasons:
                reasons.append("hex_encoded_injection")
                reasons.extend(hex_reasons)

    deduped = list(dict.fromkeys(reasons))
    return (len(deduped) > 0), deduped
