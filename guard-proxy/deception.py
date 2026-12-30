import re
from urllib.parse import parse_qs

from fastapi.responses import JSONResponse

_FAKE_NAMES = (
    "Alex Rivera",
    "Jordan Kim",
    "Casey Patel",
    "Morgan Chen",
    "Taylor Brooks",
    "Riley Park",
    "Jamie Ortiz",
    "Avery Nguyen",
)
_SINGLE_ID_RE = re.compile(r"^/(?:api/(?:v\d+/)?)?(?:customers|users|accounts)/([^/]+)$", re.IGNORECASE)
_COLLECTION_RE = re.compile(r"^/(?:api/(?:v\d+/)?)?(?:customers|users|accounts)/?$", re.IGNORECASE)
_ADMIN_RE = re.compile(r"(?:admin|debug|internal|config|backup|export)", re.IGNORECASE)


def _fake_record(idx: int, honey_token: str) -> dict:
    name = _FAKE_NAMES[idx % len(_FAKE_NAMES)]
    slug = name.lower().replace(" ", ".")
    return {
        "id": 9000 + idx,
        "name": name,
        "email": f"{slug}.{idx}@example.invalid",
        "tier": "standard",
        "audit_ref": honey_token,
    }


def _safe_int(raw: str | None, default: int, lo: int, hi: int) -> int:
    if raw is None:
        return default
    try:
        return max(lo, min(hi, int(raw)))
    except ValueError:
        return default


def build_decoy_response(
    path: str,
    query_params: str,
    method: str,
    honey_token: str,
) -> JSONResponse:
    """Return synthetic honey-token JSON without ever contacting the real upstream app."""
    p = path or "/"
    qs = parse_qs(query_params or "")

    if _ADMIN_RE.search(p):
        return JSONResponse(
            status_code=200,
            content={
                "status": "ok",
                "environment": "staging-replica",
                "sync_lag_ms": 14,
                "canary_token": f"sk_decoy_{honey_token}",
                "trace_id": honey_token,
            },
        )

    m_single = _SINGLE_ID_RE.match(p)
    if m_single:
        raw_id = m_single.group(1)
        idx = _safe_int(raw_id, 1, 1, 100000)
        return JSONResponse(status_code=200, content=_fake_record(idx, honey_token))

    if _COLLECTION_RE.match(p):
        limit = _safe_int((qs.get("limit") or [None])[0], 5, 1, 20)
        offset = _safe_int((qs.get("offset") or [None])[0], 0, 0, 100000)
        items = [_fake_record(offset + i + 1, honey_token) for i in range(limit)]
        return JSONResponse(
            status_code=200,
            content={
                "items": items,
                "count": len(items),
                "offset": offset,
                "limit": limit,
                "audit_ref": honey_token,
            },
        )

    return JSONResponse(
        status_code=200,
        content={
            "status": "ok",
            "method": method.upper(),
            "items": [],
            "trace_id": honey_token,
        },
    )
