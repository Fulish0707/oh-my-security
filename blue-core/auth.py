import base64
from collections import OrderedDict, deque
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

SESSION_COOKIE_NAME = "aegis_session"
API_KEY_PREFIX = "aegis_"


def hash_api_key(raw_key: str) -> str:
    """Compute SHA-256 hex digest of a scoped API key."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def generate_api_key() -> tuple[str, str, str, str]:
    """Generate a scoped API key returning (key_id, plaintext, sha256_hash, display_prefix)."""
    key_id = f"ak_{secrets.token_hex(6)}"
    secret_part = secrets.token_urlsafe(24)
    plaintext = f"{API_KEY_PREFIX}{key_id}.{secret_part}"
    return key_id, plaintext, hash_api_key(plaintext), plaintext[:10]


def parse_api_key_id(raw_key: str) -> str | None:
    """Extract key_id ('ak_<hex>') from a scoped API key, or None if format does not match."""
    if not raw_key or not raw_key.startswith(API_KEY_PREFIX):
        return None
    body = raw_key[len(API_KEY_PREFIX) :]
    if "." not in body:
        return None
    key_id, _, secret_part = body.partition(".")
    if not key_id.startswith("ak_") or len(key_id) < 7 or len(secret_part) < 16:
        return None
    return key_id


def verify_api_key_hash(raw_key: str, stored_hash: str) -> bool:
    """Constant-time verification of a raw API key against its stored SHA-256 hex digest."""
    if not raw_key or not stored_hash:
        return False
    return hmac.compare_digest(hash_api_key(raw_key), stored_hash)


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    padding = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + padding)


def hash_password(password: str, salt_hex: str | None = None, iterations: int = 120000) -> str:
    """Create a pbkdf2_sha256$iterations$salt$hex password hash using stdlib only."""
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password(candidate: str, plain_password: str, password_hash: str = "") -> bool:
    """Constant-time password check supporting pbkdf2_sha256 hash or plain fallback."""
    if not candidate:
        return False
    if password_hash:
        if not password_hash.startswith("pbkdf2_sha256$"):
            return False
        parts = password_hash.split("$")
        if len(parts) != 4:
            return False
        try:
            iterations = int(parts[1])
            salt = bytes.fromhex(parts[2])
            expected_hex = parts[3]
            derived = hashlib.pbkdf2_hmac(
                "sha256", candidate.encode("utf-8"), salt, iterations
            ).hex()
            return hmac.compare_digest(derived, expected_hex)
        except (ValueError, TypeError):
            return False
    if not plain_password:
        return False
    return hmac.compare_digest(candidate.encode("utf-8"), plain_password.encode("utf-8"))


def create_session_token(
    username: str,
    secret: str,
    ttl_seconds: int = 43200,
    role: str = "admin",
    now: float | None = None,
    session_epoch: int = 0,
    jti: str | None = None,
) -> str:
    """Mint an HMAC-SHA256 signed session token with jti and session_epoch."""
    ts = int(time.time() if now is None else now)
    token_jti = jti if jti is not None else secrets.token_hex(12)
    payload = {
        "u": username,
        "r": role,
        "exp": ts + max(60, int(ttl_seconds)),
        "jti": token_jti,
        "ep": int(session_epoch),
    }
    body_b64 = _b64u_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(secret.encode("utf-8"), body_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{body_b64}.{_b64u_encode(sig)}"


def verify_session_token(
    token: str,
    secret: str,
    now: float | None = None,
) -> dict[str, Any] | None:
    """Verify HMAC-SHA256 signature and expiration; return payload dict or None."""
    if not token or "." not in token:
        return None
    parts = token.split(".")
    if len(parts) != 2:
        return None
    body_b64, sig_b64 = parts
    expected_sig = hmac.new(
        secret.encode("utf-8"), body_b64.encode("ascii"), hashlib.sha256
    ).digest()
    if not hmac.compare_digest(_b64u_encode(expected_sig), sig_b64):
        return None
    try:
        payload = json.loads(_b64u_decode(body_b64).decode("utf-8"))
        if not isinstance(payload, dict):
            return None
        exp = int(payload.get("exp", 0))
        ts = int(time.time() if now is None else now)
        if ts >= exp:
            return None
        return payload
    except (ValueError, TypeError, json.JSONDecodeError):
        return None


class LoginRateLimiter:
    """Bounded LRU sliding-window brute-force guard for operator sign-in."""

    def __init__(
        self,
        max_attempts: int = 5,
        window_seconds: float = 300.0,
        max_keys: int = 4096,
    ) -> None:
        self.max_attempts = max(1, int(max_attempts))
        self.window_seconds = max(10.0, float(window_seconds))
        self.max_keys = max(16, int(max_keys))
        self._failures: OrderedDict[str, deque[float]] = OrderedDict()

    def _prune(self, key: str, now: float) -> deque[float] | None:
        q = self._failures.get(key)
        if q is None:
            return None
        cutoff = now - self.window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        if not q:
            self._failures.pop(key, None)
            return None
        return q

    def is_locked(self, key: str, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        q = self._prune(key, ts)
        return bool(q is not None and len(q) >= self.max_attempts)

    def record_failure(self, key: str, now: float | None = None) -> int:
        ts = time.monotonic() if now is None else now
        q = self._prune(key, ts)
        if q is None:
            q = deque()
            self._failures[key] = q
        q.append(ts)
        self._failures.move_to_end(key)
        while len(self._failures) > self.max_keys:
            self._failures.popitem(last=False)
        return len(q)

    def reset(self, key: str) -> None:
        self._failures.pop(key, None)
