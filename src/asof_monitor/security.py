"""Security primitives for ASOF Monitor.

Provides Argon2id password hashing, HKDF-SHA256 + Fernet AEAD encryption,
server-stored revocable SQLite sessions, fixed-window rate limiting with
pending-MFA revocation, replay-protected TOTP verification, 80-bit Crockford
Base32 recovery codes, host API keys, and proxy-aware client IP/cookie helpers.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import re
import secrets
import sqlite3
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Literal, cast

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

__all__ = [
    "AUTHENTICATED_ABS_TTL",
    "AUTHENTICATED_IDLE_TTL",
    "AuthStage",
    "DecryptionError",
    "HostApiKeyRecord",
    "MFA_MAX_ATTEMPTS",
    "PENDING_MFA_TTL",
    "RateLimitResult",
    "SESSION_COOKIE_NAME",
    "SessionRecord",
    "TrustedProxyNetwork",
    "build_totp_uri",
    "check_rate_limit",
    "clear_pending_mfa_failures",
    "constant_time_eq",
    "consume_recovery_code",
    "create_session",
    "decrypt_secret",
    "encrypt_secret",
    "extract_client_ip",
    "generate_csrf_token",
    "generate_host_api_key",
    "generate_recovery_codes",
    "generate_session_token",
    "generate_totp_secret",
    "get_session",
    "hash_client_ip",
    "hash_host_api_key",
    "hash_password",
    "hash_recovery_code",
    "hash_session_token",
    "hmac_sha256_hex",
    "is_key_rotation_due",
    "needs_rehash",
    "normalize_recovery_code",
    "parse_host_api_key",
    "record_pending_mfa_failure",
    "reset_rate_limit",
    "revoke_all_user_sessions",
    "revoke_other_user_sessions",
    "revoke_session",
    "rotate_session",
    "sha256_hex",
    "should_set_secure_cookie",
    "store_recovery_codes",
    "touch_session",
    "verify_csrf_token",
    "verify_dummy_password",
    "verify_host_api_key",
    "verify_password",
    "verify_totp_code",
]

AuthStage = Literal["pending_mfa", "authenticated"]
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
TrustedProxyNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

SESSION_COOKIE_NAME = "asof_session"
AUTHENTICATED_IDLE_TTL = timedelta(hours=12)
AUTHENTICATED_ABS_TTL = timedelta(hours=24)
PENDING_MFA_TTL = timedelta(minutes=5)
MFA_MAX_ATTEMPTS = 5

_VALID_AUTH_STAGES = frozenset({"pending_mfa", "authenticated"})
_AEAD_HKDF_SALT = b"asof-monitor-aead-v1"
_MFA_BUCKET_PREFIX = "mfa_session:"
_CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_CROCKFORD_SET = frozenset(_CROCKFORD_ALPHABET)
_CROCKFORD_TRANSLATION = str.maketrans({"O": "0", "I": "1", "L": "1"})
_RECOVERY_CODE_LENGTH = 16
_RECOVERY_CODE_COUNT_DEFAULT = 10
_HOST_KEY_RE = re.compile(r"^asof_hk_([0-9a-f]{12})_([A-Za-z0-9_-]{43})$")
_DUMMY_KEY_DIGEST = hashlib.sha256(b"asof-monitor-dummy-host-key-digest").hexdigest()

_PASSWORD_HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
_DUMMY_PASSWORD_HASH = _PASSWORD_HASHER.hash(secrets.token_urlsafe(32))

try:
    from pyotp.exceptions import OTPVerificationError as _OTPVerificationError
except ImportError:  # pragma: no cover - older pyotp fallback
    _OTPVerificationError = None  # type: ignore[assignment]


class DecryptionError(Exception):
    """Raised when an AEAD-encrypted secret cannot be authenticated or decrypted."""


@dataclass(frozen=True, slots=True)
class SessionRecord:
    """In-memory representation of a row in the ``sessions`` table."""

    id: str
    user_id: int
    csrf_token: str = field(repr=False)
    auth_stage: AuthStage
    ip_hash: str | None
    created_at: str
    expires_at: str
    last_seen_at: str


@dataclass(frozen=True, slots=True)
class RateLimitResult:
    """Outcome of a fixed-window rate-limit check."""

    allowed: bool
    attempt_count: int
    limit: int
    retry_after_sec: int


@dataclass(frozen=True, slots=True)
class HostApiKeyRecord:
    """Authenticated host API key metadata (excludes ``key_hash``)."""

    id: int
    label: str
    key_prefix: str
    machine_scope: str | None
    created_by: int
    created_at: str
    last_used_at: str | None
    revoked_at: str | None


def _utc_now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_utc_iso(value: str) -> datetime:
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _validate_secret_key(secret_key: str) -> bytes:
    if not isinstance(secret_key, str) or not secret_key:
        raise ValueError("secret_key must be a non-empty string")
    return secret_key.encode("utf-8")


def _mfa_session_bucket_key(session_id: str) -> str:
    return f"{_MFA_BUCKET_PREFIX}{session_id}"


# ---------------------------------------------------------------------------
# 1. Password KDF (Argon2id via argon2-cffi)
# ---------------------------------------------------------------------------


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    if not isinstance(password, str) or not password:
        raise ValueError("password must be a non-empty string")
    return _PASSWORD_HASHER.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a password against an Argon2id PHC string."""
    if (
        not isinstance(password_hash, str)
        or not password_hash
        or not isinstance(password, str)
    ):
        return False
    try:
        return _PASSWORD_HASHER.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    """Return True if a valid Argon2id hash should be upgraded to current parameters."""
    if not isinstance(password_hash, str) or not password_hash:
        return False
    try:
        return _PASSWORD_HASHER.check_needs_rehash(password_hash)
    except InvalidHashError:
        return False


def verify_dummy_password(password: str) -> None:
    """Execute an Argon2id verification against a dummy hash to equalize timing."""
    verify_password(_DUMMY_PASSWORD_HASH, password if isinstance(password, str) else "")


# ---------------------------------------------------------------------------
# 2. HKDF-SHA256 + Fernet AEAD
# ---------------------------------------------------------------------------


def _derive_fernet(secret_key: str, *, purpose: str = "aead") -> Fernet:
    key_material = _validate_secret_key(secret_key)
    if not isinstance(purpose, str) or not purpose:
        raise ValueError("purpose must be a non-empty string")
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_AEAD_HKDF_SALT,
        info=purpose.encode("utf-8"),
    ).derive(key_material)
    return Fernet(base64.urlsafe_b64encode(derived))


def encrypt_secret(plaintext: str, secret_key: str, *, purpose: str = "aead") -> str:
    """Encrypt ``plaintext`` using HKDF-SHA256-derived Fernet AEAD."""
    if not isinstance(plaintext, str):
        raise ValueError("plaintext must be a string")
    fernet = _derive_fernet(secret_key, purpose=purpose)
    return fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(token: str, secret_key: str, *, purpose: str = "aead") -> str:
    """Decrypt a Fernet token derived for ``purpose``; raise ``DecryptionError`` on failure."""
    if not isinstance(token, str) or not token:
        raise DecryptionError("Encrypted token is empty or invalid.")
    try:
        fernet = _derive_fernet(secret_key, purpose=purpose)
        plaintext_bytes = fernet.decrypt(token.encode("ascii"))
        return plaintext_bytes.decode("utf-8")
    except (InvalidToken, ValueError, TypeError, UnicodeDecodeError) as exc:
        raise DecryptionError("Failed to decrypt secret.") from exc


# ---------------------------------------------------------------------------
# 3. HMAC-SHA256 & Key Hashing
# ---------------------------------------------------------------------------


def hmac_sha256_hex(secret_key: str, data: str) -> str:
    """Return the lowercase hex HMAC-SHA256 digest of UTF-8 ``data``."""
    key_bytes = _validate_secret_key(secret_key)
    if not isinstance(data, str):
        raise ValueError("data must be a string")
    return hmac.new(key_bytes, data.encode("utf-8"), hashlib.sha256).hexdigest()


def sha256_hex(value: str) -> str:
    """Return the lowercase hex SHA-256 digest of UTF-8 ``value``."""
    if not isinstance(value, str):
        raise ValueError("value must be a string")
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def constant_time_eq(a: str, b: str) -> bool:
    """Compare two strings in constant time over UTF-8 encoded bytes."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


# ---------------------------------------------------------------------------
# 4. Server-Stored Revocable SQLite Sessions
# ---------------------------------------------------------------------------


def generate_session_token() -> str:
    """Generate a 256-bit URL-safe random session token."""
    return secrets.token_urlsafe(32)


def hash_session_token(raw_token: str) -> str:
    """Return the SHA-256 hex digest stored in ``sessions.id``."""
    return sha256_hex(raw_token)


def generate_csrf_token() -> str:
    """Generate a 256-bit hex synchronizer CSRF token."""
    return secrets.token_hex(32)


def verify_csrf_token(expected: str, provided: str | None) -> bool:
    """Validate a CSRF token in constant time."""
    if not expected or not provided:
        return False
    return constant_time_eq(expected, provided)


def hash_client_ip(client_ip: str | None, secret_key: str) -> str | None:
    """Return a truncated keyed HMAC digest of ``client_ip``, or ``None`` if absent."""
    if client_ip is None:
        return None
    cleaned = client_ip.strip()
    if not cleaned:
        return None
    return hmac_sha256_hex(secret_key, f"ip:{cleaned}")[:32]


def _row_to_session(row: sqlite3.Row) -> SessionRecord:
    return SessionRecord(
        id=str(row["id"]),
        user_id=int(row["user_id"]),
        csrf_token=str(row["csrf_token"]),
        auth_stage=cast(AuthStage, str(row["auth_stage"])),
        ip_hash=str(row["ip_hash"]) if row["ip_hash"] is not None else None,
        created_at=str(row["created_at"]),
        expires_at=str(row["expires_at"]),
        last_seen_at=str(row["last_seen_at"]),
    )


def create_session(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    auth_stage: AuthStage,
    client_ip: str | None,
    secret_key: str,
    now: datetime | None = None,
) -> tuple[str, SessionRecord]:
    """Insert a new session row and return ``(raw_token, SessionRecord)``."""
    if auth_stage not in _VALID_AUTH_STAGES:
        raise ValueError(f"Invalid auth_stage: {auth_stage!r}")
    ref_now = _utc_now(now)
    raw_token = generate_session_token()
    session_id = hash_session_token(raw_token)
    csrf_token = generate_csrf_token()
    ip_hash = hash_client_ip(client_ip, secret_key)
    ttl = PENDING_MFA_TTL if auth_stage == "pending_mfa" else AUTHENTICATED_ABS_TTL
    created_at = _format_utc_iso(ref_now)
    expires_at = _format_utc_iso(ref_now + ttl)
    last_seen_at = created_at

    conn.execute(
        """
        INSERT INTO sessions (
            id, user_id, csrf_token, auth_stage, ip_hash,
            created_at, expires_at, last_seen_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            session_id,
            user_id,
            csrf_token,
            auth_stage,
            ip_hash,
            created_at,
            expires_at,
            last_seen_at,
        ),
    )
    record = SessionRecord(
        id=session_id,
        user_id=user_id,
        csrf_token=csrf_token,
        auth_stage=auth_stage,
        ip_hash=ip_hash,
        created_at=created_at,
        expires_at=expires_at,
        last_seen_at=last_seen_at,
    )
    return raw_token, record


def get_session(
    conn: sqlite3.Connection,
    raw_token: str | None,
    *,
    now: datetime | None = None,
) -> SessionRecord | None:
    """Look up a non-expired session without mutating the database."""
    if not raw_token or not isinstance(raw_token, str):
        return None
    session_id = hash_session_token(raw_token)
    row = conn.execute(
        """
        SELECT id, user_id, csrf_token, auth_stage, ip_hash,
               created_at, expires_at, last_seen_at
        FROM sessions
        WHERE id = ?
        """,
        (session_id,),
    ).fetchone()
    if row is None:
        return None

    record = _row_to_session(row)
    ref_now = _utc_now(now)
    try:
        expires_at = _parse_utc_iso(record.expires_at)
        created_at = _parse_utc_iso(record.created_at)
        last_seen_at = _parse_utc_iso(record.last_seen_at)
    except ValueError:
        return None

    if expires_at <= ref_now:
        return None

    if record.auth_stage == "authenticated":
        if last_seen_at + AUTHENTICATED_IDLE_TTL <= ref_now:
            return None
        if created_at + AUTHENTICATED_ABS_TTL <= ref_now:
            return None

    return record


def touch_session(
    conn: sqlite3.Connection,
    session_id: str,
    *,
    now: datetime | None = None,
) -> None:
    """Update ``sessions.last_seen_at`` for an active session."""
    last_seen_at = _format_utc_iso(_utc_now(now))
    conn.execute(
        "UPDATE sessions SET last_seen_at = ? WHERE id = ?",
        (last_seen_at, session_id),
    )


def revoke_session(conn: sqlite3.Connection, session_id: str) -> None:
    """Delete a session row and its associated pending-MFA failure bucket."""
    conn.execute("DELETE FROM sessions WHERE id = ?", (session_id,))
    conn.execute(
        "DELETE FROM rate_limit_buckets WHERE bucket_key = ?",
        (_mfa_session_bucket_key(session_id),),
    )


def rotate_session(
    conn: sqlite3.Connection,
    old_session_id: str,
    *,
    user_id: int,
    auth_stage: AuthStage,
    client_ip: str | None,
    secret_key: str,
    now: datetime | None = None,
) -> tuple[str, SessionRecord]:
    """Revoke ``old_session_id`` and issue a new session token and CSRF token."""
    revoke_session(conn, old_session_id)
    return create_session(
        conn,
        user_id=user_id,
        auth_stage=auth_stage,
        client_ip=client_ip,
        secret_key=secret_key,
        now=now,
    )


def revoke_other_user_sessions(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    keep_session_id: str,
) -> int:
    """Delete all sessions for ``user_id`` except ``keep_session_id``."""
    rows = conn.execute(
        "SELECT id FROM sessions WHERE user_id = ? AND id != ?",
        (user_id, keep_session_id),
    ).fetchall()
    if rows:
        bucket_params = [(_mfa_session_bucket_key(str(row["id"])),) for row in rows]
        conn.executemany(
            "DELETE FROM rate_limit_buckets WHERE bucket_key = ?",
            bucket_params,
        )
    cur = conn.execute(
        "DELETE FROM sessions WHERE user_id = ? AND id != ?",
        (user_id, keep_session_id),
    )
    return cur.rowcount


def revoke_all_user_sessions(
    conn: sqlite3.Connection,
    *,
    user_id: int,
) -> int:
    """Delete all sessions for ``user_id`` and their pending-MFA failure buckets."""
    rows = conn.execute(
        "SELECT id FROM sessions WHERE user_id = ?",
        (user_id,),
    ).fetchall()
    if rows:
        bucket_params = [(_mfa_session_bucket_key(str(row["id"])),) for row in rows]
        conn.executemany(
            "DELETE FROM rate_limit_buckets WHERE bucket_key = ?",
            bucket_params,
        )
    cur = conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    return cur.rowcount


# ---------------------------------------------------------------------------
# 5. Fixed-Window Rate Limiter & Pending-MFA Failure Revocation
# ---------------------------------------------------------------------------


def check_rate_limit(
    conn: sqlite3.Connection,
    bucket_key: str,
    limit: int,
    window_sec: int,
    *,
    now_ts: int | None = None,
    consume: bool = True,
) -> RateLimitResult:
    """Check (and optionally increment) a fixed-window rate-limit bucket."""
    if not isinstance(bucket_key, str) or not bucket_key:
        raise ValueError("bucket_key must be a non-empty string")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError(f"limit must be an integer >= 1, got {limit!r}")
    if isinstance(window_sec, bool) or not isinstance(window_sec, int) or window_sec < 1:
        raise ValueError(f"window_sec must be an integer >= 1, got {window_sec!r}")

    current_ts = int(time.time()) if now_ts is None else int(now_ts)
    row = conn.execute(
        "SELECT window_start, attempt_count FROM rate_limit_buckets WHERE bucket_key = ?",
        (bucket_key,),
    ).fetchone()

    if row is None or (current_ts - int(row["window_start"])) >= window_sec:
        if consume:
            conn.execute(
                """
                INSERT INTO rate_limit_buckets (bucket_key, window_start, attempt_count)
                VALUES (?, ?, 1)
                ON CONFLICT(bucket_key) DO UPDATE SET
                    window_start = excluded.window_start,
                    attempt_count = 1
                """,
                (bucket_key, current_ts),
            )
            new_count = 1
            allowed = new_count <= limit
            retry_after_sec = 0 if allowed else window_sec
            return RateLimitResult(
                allowed=allowed,
                attempt_count=new_count,
                limit=limit,
                retry_after_sec=retry_after_sec,
            )
        return RateLimitResult(
            allowed=True,
            attempt_count=0,
            limit=limit,
            retry_after_sec=0,
        )

    window_start = int(row["window_start"])
    existing_count = int(row["attempt_count"])
    elapsed = max(0, current_ts - window_start)

    if consume:
        new_count = existing_count + 1
        conn.execute(
            "UPDATE rate_limit_buckets SET attempt_count = ? WHERE bucket_key = ?",
            (new_count, bucket_key),
        )
        allowed = new_count <= limit
    else:
        new_count = existing_count
        allowed = existing_count < limit

    retry_after_sec = 0 if allowed else max(1, window_sec - elapsed)
    return RateLimitResult(
        allowed=allowed,
        attempt_count=new_count,
        limit=limit,
        retry_after_sec=retry_after_sec,
    )


def reset_rate_limit(conn: sqlite3.Connection, bucket_key: str) -> None:
    """Delete a rate-limit bucket (e.g. after successful authentication)."""
    conn.execute("DELETE FROM rate_limit_buckets WHERE bucket_key = ?", (bucket_key,))


def record_pending_mfa_failure(
    conn: sqlite3.Connection,
    session_id: str,
    *,
    max_attempts: int = MFA_MAX_ATTEMPTS,
    window_sec: int = 300,
    now_ts: int | None = None,
) -> tuple[int, bool]:
    """Record a failed MFA or recovery-code attempt; revoke session at ``max_attempts``.

    Uses a dedicated ``mfa_session:<session_id>`` bucket separate from IP/user
    rate-limit buckets so both MFA and recovery challenges share the same
    per-session failure cap.
    """
    result = check_rate_limit(
        conn,
        _mfa_session_bucket_key(session_id),
        max_attempts,
        window_sec,
        now_ts=now_ts,
        consume=True,
    )
    if result.attempt_count >= max_attempts:
        revoke_session(conn, session_id)
        return result.attempt_count, True
    return result.attempt_count, False


def clear_pending_mfa_failures(conn: sqlite3.Connection, session_id: str) -> None:
    """Remove the pending-MFA failure bucket for ``session_id``."""
    reset_rate_limit(conn, _mfa_session_bucket_key(session_id))


# ---------------------------------------------------------------------------
# 6. TOTP (pyotp) with Replay Lock
# ---------------------------------------------------------------------------


def generate_totp_secret() -> str:
    """Generate a random RFC 6238 base32 TOTP secret."""
    return pyotp.random_base32()


def build_totp_uri(secret: str, username: str, issuer: str = "ASOF Monitor") -> str:
    """Build an ``otpauth://`` provisioning URI for authenticator apps."""
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)


def verify_totp_code(
    secret: str,
    code: str,
    last_used_step: int | None,
    *,
    valid_window: int = 1,
    for_time: int | None = None,
) -> int | None:
    """Verify a 6-digit TOTP code and enforce replay protection.

    Returns the matched integer time-step counter when valid and strictly newer
    than ``last_used_step``, or ``None`` otherwise.
    """
    if isinstance(valid_window, bool) or not isinstance(valid_window, int) or valid_window < 0:
        raise ValueError(f"valid_window must be an integer >= 0, got {valid_window!r}")
    if not isinstance(secret, str) or not secret or not isinstance(code, str):
        return None

    cleaned = "".join(code.split())
    if len(cleaned) != 6 or not cleaned.isascii() or not cleaned.isdigit():
        return None

    ref_time = int(time.time()) if for_time is None else for_time
    try:
        totp = pyotp.TOTP(secret)
    except (ValueError, TypeError):
        return None

    matched_step: int | None = None
    verify_and_get = getattr(totp, "verify_and_get_timecode", None)
    if callable(verify_and_get):
        try:
            raw_step = verify_and_get(
                cleaned,
                for_time=ref_time,
                valid_window=valid_window,
            )
            if raw_step is None or isinstance(raw_step, bool):
                return None
            matched_step = int(raw_step)
        except (ValueError, TypeError):
            return None
        except Exception as exc:
            if _OTPVerificationError is not None and isinstance(exc, _OTPVerificationError):
                return None
            raise
    else:
        try:
            base_step = totp.timecode(datetime.fromtimestamp(ref_time, tz=timezone.utc))
            cleaned_bytes = cleaned.encode("ascii")
            for offset in range(-valid_window, valid_window + 1):
                candidate_step = base_step + offset
                expected = totp.generate_otp(candidate_step).encode("ascii")
                if hmac.compare_digest(cleaned_bytes, expected):
                    matched_step = candidate_step
                    break
        except (ValueError, TypeError):
            return None

    if matched_step is None:
        return None
    if last_used_step is not None and matched_step <= last_used_step:
        return None
    return matched_step


# ---------------------------------------------------------------------------
# 7. Recovery Codes (10x 80-bit Crockford Base32)
# ---------------------------------------------------------------------------


def normalize_recovery_code(raw: str) -> str:
    """Normalize a Crockford Base32 recovery code and validate 16-char canonical form."""
    if not isinstance(raw, str):
        raise ValueError("Recovery code must be a string.")
    compact = "".join(raw.split()).replace("-", "").upper().translate(_CROCKFORD_TRANSLATION)
    if len(compact) != _RECOVERY_CODE_LENGTH or any(ch not in _CROCKFORD_SET for ch in compact):
        raise ValueError("Invalid recovery code format.")
    return compact


def generate_recovery_codes(count: int = _RECOVERY_CODE_COUNT_DEFAULT) -> list[str]:
    """Generate ``count`` unique 80-bit Crockford Base32 recovery codes."""
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise ValueError(f"count must be an integer >= 1, got {count!r}")
    seen: set[str] = set()
    codes: list[str] = []
    while len(codes) < count:
        raw = "".join(secrets.choice(_CROCKFORD_ALPHABET) for _ in range(_RECOVERY_CODE_LENGTH))
        if raw in seen:
            continue
        seen.add(raw)
        codes.append(f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}-{raw[12:16]}")
    return codes


def hash_recovery_code(code: str, secret_key: str) -> str:
    """Return the domain-separated HMAC-SHA256 digest of a normalized recovery code."""
    normalized = normalize_recovery_code(code)
    return hmac_sha256_hex(secret_key, f"recovery:{normalized}")


def store_recovery_codes(
    conn: sqlite3.Connection,
    user_id: int,
    codes: Sequence[str],
    secret_key: str,
    *,
    now: datetime | None = None,
) -> None:
    """Replace all existing recovery codes for ``user_id`` with hashed ``codes``."""
    created_at = _format_utc_iso(_utc_now(now))
    rows = [(user_id, hash_recovery_code(code, secret_key), created_at) for code in codes]
    conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
    conn.executemany(
        """
        INSERT INTO recovery_codes (user_id, code_hash, used_at, created_at)
        VALUES (?, ?, NULL, ?)
        """,
        rows,
    )


def consume_recovery_code(
    conn: sqlite3.Connection,
    user_id: int,
    raw_code: str,
    secret_key: str,
    *,
    now: datetime | None = None,
) -> bool:
    """Atomically mark an unused recovery code as consumed; return True on success."""
    try:
        code_hash = hash_recovery_code(raw_code, secret_key)
    except ValueError:
        constant_time_eq(_DUMMY_KEY_DIGEST, _DUMMY_KEY_DIGEST)
        return False

    used_at = _format_utc_iso(_utc_now(now))
    cur = conn.execute(
        """
        UPDATE recovery_codes
        SET used_at = ?
        WHERE user_id = ? AND code_hash = ? AND used_at IS NULL
        """,
        (used_at, user_id, code_hash),
    )
    return cur.rowcount == 1


# ---------------------------------------------------------------------------
# 8. Host API Keys (asof_hk_<12>_<43>)
# ---------------------------------------------------------------------------


def generate_host_api_key() -> tuple[str, str]:
    """Generate a host API key returning ``(key_prefix, raw_key)``."""
    key_prefix = secrets.token_hex(6)
    secret_part = secrets.token_urlsafe(32)
    return key_prefix, f"asof_hk_{key_prefix}_{secret_part}"


def parse_host_api_key(raw_key: str | None) -> tuple[str, str] | None:
    """Parse ``asof_hk_<12>_<43>`` and return ``(key_prefix, raw_key)``, or ``None``."""
    if not isinstance(raw_key, str):
        return None
    match = _HOST_KEY_RE.fullmatch(raw_key)
    if match is None:
        return None
    return match.group(1), raw_key


def hash_host_api_key(raw_key: str, secret_key: str) -> str:
    """Return the domain-separated HMAC-SHA256 digest of a raw host API key."""
    return hmac_sha256_hex(secret_key, f"host_api_key:{raw_key}")


def verify_host_api_key(
    conn: sqlite3.Connection,
    raw_key: str | None,
    secret_key: str,
) -> HostApiKeyRecord | None:
    """Verify a raw host API key against active ``host_api_keys`` rows."""
    parsed = parse_host_api_key(raw_key)
    candidate_digest = hash_host_api_key(raw_key if isinstance(raw_key, str) else "", secret_key)
    if parsed is None:
        constant_time_eq(candidate_digest, _DUMMY_KEY_DIGEST)
        return None

    key_prefix, _ = parsed
    row = conn.execute(
        """
        SELECT id, label, key_prefix, key_hash, machine_scope,
               created_by, created_at, last_used_at, revoked_at
        FROM host_api_keys
        WHERE key_prefix = ? AND revoked_at IS NULL
        """,
        (key_prefix,),
    ).fetchone()
    if row is None:
        constant_time_eq(candidate_digest, _DUMMY_KEY_DIGEST)
        return None

    if not constant_time_eq(candidate_digest, str(row["key_hash"])):
        return None

    return HostApiKeyRecord(
        id=int(row["id"]),
        label=str(row["label"]),
        key_prefix=str(row["key_prefix"]),
        machine_scope=str(row["machine_scope"]) if row["machine_scope"] is not None else None,
        created_by=int(row["created_by"]),
        created_at=str(row["created_at"]),
        last_used_at=str(row["last_used_at"]) if row["last_used_at"] is not None else None,
        revoked_at=str(row["revoked_at"]) if row["revoked_at"] is not None else None,
    )


def is_key_rotation_due(
    created_at: str,
    warn_days: int = 90,
    *,
    now: datetime | None = None,
) -> bool:
    """Return True if a key created at ``created_at`` has reached ``warn_days`` age."""
    if isinstance(warn_days, bool) or not isinstance(warn_days, int) or warn_days < 1:
        raise ValueError(f"warn_days must be an integer >= 1, got {warn_days!r}")
    created_dt = _parse_utc_iso(created_at)
    ref_now = _utc_now(now)
    return (ref_now - created_dt) >= timedelta(days=warn_days)


# ---------------------------------------------------------------------------
# 9. Proxy-Aware Client IP & Secure Cookie Helpers
# ---------------------------------------------------------------------------


def _parse_ip(raw: str | None) -> IPAddress | None:
    if not isinstance(raw, str):
        return None
    token = raw.strip()
    if not token:
        return None
    try:
        return ipaddress.ip_address(token)
    except ValueError:
        return None


def _parse_trusted_networks(
    trusted_proxy_ips: Sequence[str | TrustedProxyNetwork],
) -> tuple[TrustedProxyNetwork, ...]:
    networks: list[TrustedProxyNetwork] = []
    for entry in trusted_proxy_ips:
        if isinstance(entry, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            networks.append(entry)
        elif isinstance(entry, str):
            token = entry.strip()
            if not token:
                continue
            networks.append(ipaddress.ip_network(token, strict=False))
        else:
            raise ValueError(f"Invalid trusted proxy entry: {entry!r}")
    return tuple(networks)


def _is_trusted_proxy(
    ip: IPAddress | None,
    networks: tuple[TrustedProxyNetwork, ...],
) -> bool:
    if ip is None:
        return False
    for net in networks:
        if ip.version == net.version and ip in net:
            return True
    return False


def extract_client_ip(
    remote_host: str | None,
    x_forwarded_for: str | None,
    trusted_proxy_ips: Sequence[str | TrustedProxyNetwork],
) -> str:
    """Resolve the client IP, honoring ``X-Forwarded-For`` only from trusted proxies.

    Walks ``X-Forwarded-For`` from rightmost to leftmost and returns the first
    valid IP address not belonging to ``trusted_proxy_ips``. Invalid tokens are
    ignored. Falls back to ``remote_host`` if no untrusted valid IP is found.
    """
    remote_clean = remote_host.strip() if isinstance(remote_host, str) else ""
    remote_ip = _parse_ip(remote_clean)
    networks = _parse_trusted_networks(trusted_proxy_ips)

    if remote_ip is None or not _is_trusted_proxy(remote_ip, networks):
        return remote_clean

    if not isinstance(x_forwarded_for, str) or not x_forwarded_for.strip():
        return str(remote_ip)

    for raw_part in reversed(x_forwarded_for.split(",")):
        candidate_ip = _parse_ip(raw_part)
        if candidate_ip is None:
            continue
        if not _is_trusted_proxy(candidate_ip, networks):
            return str(candidate_ip)

    return str(remote_ip)


def should_set_secure_cookie(
    cookie_secure_mode: str,
    scheme: str,
    remote_host: str | None,
    x_forwarded_proto: str | None,
    trusted_proxy_ips: Sequence[str | TrustedProxyNetwork],
) -> bool:
    """Determine whether session cookies should carry the ``Secure`` attribute."""
    mode = cookie_secure_mode.strip().lower() if isinstance(cookie_secure_mode, str) else ""
    if mode == "true":
        return True
    if mode == "false":
        return False
    if mode != "auto":
        raise ValueError(
            f"Invalid cookie_secure_mode: {cookie_secure_mode!r}. "
            "Expected one of: auto, true, false."
        )

    if isinstance(scheme, str) and scheme.strip().lower() == "https":
        return True

    networks = _parse_trusted_networks(trusted_proxy_ips)
    remote_ip = _parse_ip(remote_host)
    if not _is_trusted_proxy(remote_ip, networks):
        return False

    if not isinstance(x_forwarded_proto, str) or not x_forwarded_proto.strip():
        return False

    parts = [part.strip().lower() for part in x_forwarded_proto.split(",") if part.strip()]
    if not parts:
        return False
    return parts[-1] == "https"
