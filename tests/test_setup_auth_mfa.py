"""Tests for ASOF Monitor setup, authentication, MFA, config, labels, and static assets."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import MappingProxyType

import pyotp
import pytest
from argon2 import PasswordHasher

from asof_monitor import config, labels, main, security

# --- Layer 1-2 Unit & Component Tests ---

_PACKAGE_ROOT = Path(__file__).resolve().parents[1] / "src" / "asof_monitor"
_STATIC_DIR = _PACKAGE_ROOT / "static"
_TOKENS_CSS = _STATIC_DIR / "css" / "tokens.css"
_FONTS_DIR = _STATIC_DIR / "fonts"
_THEME_TOGGLE_JS = _STATIC_DIR / "js" / "theme-toggle.js"
_TEMPLATES_DIR = _PACKAGE_ROOT / "templates"

_VALID_SECRET = "a" * 32
_OTHER_SECRET = "b" * 32
_FIXED_TIME = 1_765_000_000
_STEP_SECONDS = 30

_EXPECTED_LABELS = {
    "monitored_jobs": "Monitored Jobs",
    "newly_detected_jobs": "Newly Detected Jobs",
    "waiting_review": "Waiting Review",
    "already_monitored": "Already Monitored",
    "first_run_buffer_hrs": "First-Run Buffer (hrs)",
    "start_monitoring": "Start Monitoring",
    "recent_runs": "Recent Runs",
    "connected_machines": "Connected Machines",
    "mark_as_seen": "Mark as Seen",
    "mute_missed_alerts": "Mute Missed Alerts",
    "host_api_keys": "Host API Keys",
}

_DARK_TOKENS_DESIGN_S2 = {
    "--asof-bg-canvas": "#141312",
    "--asof-bg-surface": "#1D1B1A",
    "--asof-bg-well": "#272422",
    "--asof-border-hairline": "#35312E",
    "--asof-text-primary": "#F5F3EE",
    "--asof-text-secondary": "#A8A29E",
    "--asof-text-muted": "#78716C",
    "--asof-text-on-accent": "#141312",
    "--asof-accent-primary": "#FBBF24",
    "--asof-accent-primary-tint": "#3A2C11",
    "--asof-status-healthy": "#2DD4BF",
    "--asof-status-healthy-tint": "#102B27",
    "--asof-status-alert": "#60A5FA",
    "--asof-status-alert-tint": "#172554",
}

_LIGHT_TOKENS_DESIGN_S2 = {
    "--asof-bg-canvas": "#F7F5F0",
    "--asof-bg-surface": "#FFFFFF",
    "--asof-bg-well": "#EDEAE3",
    "--asof-border-hairline": "#D6D1C7",
    "--asof-text-primary": "#1C1917",
    "--asof-text-secondary": "#57534E",
    "--asof-text-muted": "#78716C",
    "--asof-text-on-accent": "#1C1917",
    "--asof-accent-primary": "#FBBF24",
    "--asof-accent-primary-tint": "#FEF3C7",
    "--asof-status-healthy": "#0F766E",
    "--asof-status-healthy-tint": "#CCFBF1",
    "--asof-status-alert": "#1D4ED8",
    "--asof-status-alert-tint": "#EFF6FF",
}

_EXPECTED_FONTS = (
    "Sora-SemiBold.woff2",
    "Manrope-Regular.woff2",
    "GoogleSansCode-Regular.woff2",
)

_FORBIDDEN_PINK_ROSE_PATTERNS = (
    r"#fb7185",
    r"#f43f5e",
    r"#ec4899",
    r"\brose-",
    r"\bpink-",
)

_INTERNAL_TERM_PATTERNS = (
    r"\bagentos\b",
    r"\bcontabo\b",
    r"\bmac\s+mini\b",
    r"\bmacbook\b",
    r"\bubs\b",
    r"\bvault-keyproxy\b",
    r"\bergo-proxy\b",
    r"\basof_observatory\b",
    r"\basof_spooler\b",
    r"\basof_relay\b",
    r"\basof-whois\b",
    r"\bdevttyac\b",
    r"\basof\s+v1\.1\b",
    r"\binternal\s+asof\b",
    r"\bdesign\.md\b",
    r"\bsl-1\b",
    r"\breq-\d+\b",
    r"\bcr-\d+\b",
    r"\bg[23]-d4-i-\d+\b",
)


def _extract_css_block(css_text: str, selector_substring: str) -> str:
    """Extract the declaration body of the first CSS rule matching ``selector_substring``."""
    idx = css_text.find(selector_substring)
    assert idx != -1, f"CSS selector {selector_substring!r} not found"
    open_brace = css_text.index("{", idx)
    close_brace = css_text.index("}", open_brace)
    return css_text[open_brace + 1 : close_brace]


def _extract_css_vars(block: str) -> dict[str, str]:
    """Parse ``--var: value;`` pairs from a CSS declaration block (case-preserved)."""
    return {
        name: value.strip()
        for name, value in re.findall(r"(--[a-z0-9-]+)\s*:\s*([^;]+);", block)
    }


def _strip_css_comments(css_text: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css_text, flags=re.DOTALL)


def _strip_js_comments(js_text: str) -> str:
    without_block = re.sub(r"/\*.*?\*/", "", js_text, flags=re.DOTALL)
    return re.sub(r"//.*", "", without_block)


def _totp_at(secret: str, timestamp: int) -> str:
    return pyotp.TOTP(secret).at(timestamp)


# ---------------------------------------------------------------------------
# 1. config.py & labels.py
# ---------------------------------------------------------------------------


class TestConfig:
    @pytest.mark.parametrize(
        "secret_env",
        [
            {},
            {"ASOF_SECRET_KEY": ""},
            {"ASOF_SECRET_KEY": "   "},
            {"ASOF_SECRET_KEY": "x" * 31},
        ],
    )
    def test_production_fails_closed_on_missing_or_short_secret(
        self, secret_env: dict[str, str]
    ) -> None:
        env = {"ASOF_ENV": "production", **secret_env}
        with pytest.raises(SystemExit) as exc_info:
            config.load_settings(env)
        assert exc_info.value.code == 1

    def test_production_accepts_32_byte_secret_with_defaults(self) -> None:
        settings = config.load_settings(
            {"ASOF_ENV": "production", "ASOF_SECRET_KEY": _VALID_SECRET}
        )
        assert settings.env == "production"
        assert settings.db_path == Path("/data/asof_monitor.db")
        assert settings.secret_key == _VALID_SECRET
        assert settings.cookie_secure == "auto"
        assert settings.trusted_proxy_ips == ()
        assert settings.allow_private_webhooks is False
        assert settings.key_rotation_warn_days == 90
        assert settings.run_retention_days == 30
        assert settings.audit_retention_days == 90
        assert _VALID_SECRET not in repr(settings)

    def test_valid_settings_parsing_custom_values(self, tmp_path: Path) -> None:
        db_file = tmp_path / "custom.db"
        settings = config.load_settings(
            {
                "ASOF_ENV": "PRODUCTION",
                "ASOF_DB_PATH": str(db_file),
                "ASOF_SECRET_KEY": _VALID_SECRET,
                "ASOF_COOKIE_SECURE": "TRUE",
                "ASOF_TRUSTED_PROXY_IPS": " 127.0.0.1 , 10.0.0.5/8 , ::1 , ",
                "ASOF_ALLOW_PRIVATE_WEBHOOKS": "yes",
                "ASOF_KEY_ROTATION_WARN_DAYS": "45",
                "ASOF_RUN_RETENTION_DAYS": "14",
                "ASOF_AUDIT_RETENTION_DAYS": "180",
            }
        )
        assert settings.db_path == db_file
        assert settings.env == "production"
        assert settings.cookie_secure == "true"
        assert settings.trusted_proxy_ips == ("127.0.0.1", "10.0.0.0/8", "::1")
        assert settings.allow_private_webhooks is True
        assert settings.key_rotation_warn_days == 45
        assert settings.run_retention_days == 14
        assert settings.audit_retention_days == 180

    @pytest.mark.parametrize(
        ("raw_value", "expected"),
        [
            ("false", False),
            ("0", False),
            ("no", False),
            ("off", False),
            ("true", True),
            ("1", True),
            ("yes", True),
            ("on", True),
            ("", False),
        ],
    )
    def test_allow_private_webhooks_bool_parsing(
        self, raw_value: str, expected: bool
    ) -> None:
        settings = config.load_settings(
            {
                "ASOF_ENV": "production",
                "ASOF_SECRET_KEY": _VALID_SECRET,
                "ASOF_ALLOW_PRIVATE_WEBHOOKS": raw_value,
            }
        )
        assert settings.allow_private_webhooks is expected

    @pytest.mark.parametrize(
        "overrides",
        [
            {"ASOF_ENV": "staging"},
            {"ASOF_COOKIE_SECURE": "sometimes"},
            {"ASOF_TRUSTED_PROXY_IPS": "not-an-ip"},
            {"ASOF_ALLOW_PRIVATE_WEBHOOKS": "maybe"},
            {"ASOF_KEY_ROTATION_WARN_DAYS": "0"},
            {"ASOF_RUN_RETENTION_DAYS": "-5"},
            {"ASOF_AUDIT_RETENTION_DAYS": "abc"},
        ],
    )
    def test_invalid_settings_raise_value_error(
        self, overrides: dict[str, str]
    ) -> None:
        env = {"ASOF_ENV": "production", "ASOF_SECRET_KEY": _VALID_SECRET, **overrides}
        with pytest.raises(ValueError):
            config.load_settings(env)

    def test_dev_auto_key_creation_0600_and_reuse(self, tmp_path: Path) -> None:
        data_dir = tmp_path / "dev-data"
        db_file = data_dir / "asof.db"
        key_file = data_dir / ".secret_key"

        first = config.load_settings(
            {"ASOF_ENV": "development", "ASOF_DB_PATH": str(db_file)}
        )
        assert key_file.is_file()
        assert len(first.secret_key.encode("utf-8")) >= 32
        assert stat.S_IMODE(os.lstat(key_file).st_mode) == 0o600
        assert stat.S_IMODE(os.lstat(data_dir).st_mode) == 0o700

        # Simulate widened permissions and confirm reload tightens back to 0600
        os.chmod(key_file, 0o644)
        second = config.load_settings(
            {"ASOF_ENV": "development", "ASOF_DB_PATH": str(db_file)}
        )
        assert second.secret_key == first.secret_key
        assert stat.S_IMODE(os.lstat(key_file).st_mode) == 0o600

    def test_dev_secret_refuses_symlink_key_and_short_existing_key(
        self, tmp_path: Path
    ) -> None:
        data_dir = tmp_path / "dev-sec"
        data_dir.mkdir(mode=0o700)
        real_target = tmp_path / "real_secret"
        real_target.write_text(_VALID_SECRET + "\n", encoding="utf-8")
        symlink_key = data_dir / ".secret_key"
        symlink_key.symlink_to(real_target)

        with pytest.raises(SystemExit) as exc_link:
            config.load_settings(
                {"ASOF_ENV": "development", "ASOF_DB_PATH": str(data_dir / "asof.db")}
            )
        assert exc_link.value.code == 1

        symlink_key.unlink()
        symlink_key.write_text("short-secret\n", encoding="utf-8")
        os.chmod(symlink_key, 0o600)
        with pytest.raises(SystemExit) as exc_short:
            config.load_settings(
                {"ASOF_ENV": "development", "ASOF_DB_PATH": str(data_dir / "asof.db")}
            )
        assert exc_short.value.code == 1

    def test_dev_secret_refuses_package_static_directory(self) -> None:
        bad_db = _STATIC_DIR / "should_not_create.db"
        with pytest.raises(SystemExit) as exc_info:
            config.load_settings(
                {"ASOF_ENV": "development", "ASOF_DB_PATH": str(bad_db)}
            )
        assert exc_info.value.code == 1
        assert not (_STATIC_DIR / ".secret_key").exists()


class TestLabels:
    def test_labels_is_immutable_mapping_with_all_11_canonical_strings(self) -> None:
        assert isinstance(labels.LABELS, MappingProxyType)
        assert len(labels.LABELS) == 11
        assert dict(labels.LABELS) == _EXPECTED_LABELS

        with pytest.raises(TypeError):
            labels.LABELS["monitored_jobs"] = "Tampered"  # type: ignore[index]

        for key, expected in _EXPECTED_LABELS.items():
            assert labels.get_label(key) == expected
            assert getattr(labels, key.upper()) == expected

        with pytest.raises(KeyError):
            labels.get_label("nonexistent_label")


# ---------------------------------------------------------------------------
# 2. security.py Primitives (TC-2..TC-4, CR-001)
# ---------------------------------------------------------------------------


class TestPasswordHashing:
    def test_argon2id_hash_verify_wrong_and_malformed(self) -> None:
        pw = "correct horse battery staple!"
        pw_hash = security.hash_password(pw)
        assert pw_hash.startswith("$argon2id$")
        assert security.verify_password(pw_hash, pw) is True
        assert security.verify_password(pw_hash, "wrong password") is False
        assert security.verify_password("not-a-valid-phc-hash", pw) is False
        assert security.verify_password("", pw) is False
        assert security.verify_password(None, pw) is False  # type: ignore[arg-type]
        assert security.verify_password(pw_hash, None) is False  # type: ignore[arg-type]

        with pytest.raises(ValueError):
            security.hash_password("")

    def test_needs_rehash_detects_weaker_argon2id_hash(self) -> None:
        pw = "strong-test-passphrase-123"
        current_hash = security.hash_password(pw)
        assert security.needs_rehash(current_hash) is False

        weaker_hasher = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1)
        weaker_hash = weaker_hasher.hash(pw)
        assert weaker_hash.startswith("$argon2id$")
        assert security.verify_password(weaker_hash, pw) is True
        assert security.needs_rehash(weaker_hash) is True

        assert security.needs_rehash("malformed-hash") is False
        assert security.needs_rehash("") is False

    def test_verify_dummy_password_executes_cleanly(self) -> None:
        assert security.verify_dummy_password("candidate-password") is None
        assert security.verify_dummy_password("") is None
        assert security.verify_dummy_password(None) is None  # type: ignore[arg-type]


class TestAeadEncryption:
    def test_hkdf_fernet_round_trip_including_unicode(self) -> None:
        plaintext = "JBSWY3DPEHPK3PXP:totp-🚀"
        token = security.encrypt_secret(plaintext, _VALID_SECRET, purpose="totp")
        assert token != plaintext
        assert security.decrypt_secret(token, _VALID_SECRET, purpose="totp") == plaintext

    def test_wrong_secret_cross_purpose_and_tamper_raise_decryption_error(self) -> None:
        token = security.encrypt_secret("secret-payload", _VALID_SECRET, purpose="totp")

        with pytest.raises(security.DecryptionError):
            security.decrypt_secret(token, _OTHER_SECRET, purpose="totp")

        with pytest.raises(security.DecryptionError):
            security.decrypt_secret(token, _VALID_SECRET, purpose="webhook")

        raw = bytearray(base64.urlsafe_b64decode(token.encode("ascii")))
        raw[-1] ^= 0xFF
        tampered = base64.urlsafe_b64encode(bytes(raw)).decode("ascii")
        with pytest.raises(security.DecryptionError):
            security.decrypt_secret(tampered, _VALID_SECRET, purpose="totp")

        with pytest.raises(security.DecryptionError):
            security.decrypt_secret("", _VALID_SECRET, purpose="totp")

        with pytest.raises(security.DecryptionError):
            security.decrypt_secret("non-ascii-\u00e9", _VALID_SECRET, purpose="totp")


class TestHmacAndCsrfHelpers:
    def test_hmac_sha256_hex_and_sha256_hex(self) -> None:
        data = "hello:asof"
        expected_hmac = hmac.new(
            _VALID_SECRET.encode("utf-8"), data.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        assert security.hmac_sha256_hex(_VALID_SECRET, data) == expected_hmac
        assert security.hmac_sha256_hex(_VALID_SECRET, data).islower()
        assert len(security.hmac_sha256_hex(_VALID_SECRET, data)) == 64

        with pytest.raises(ValueError):
            security.hmac_sha256_hex("", data)

        expected_sha = hashlib.sha256(data.encode("utf-8")).hexdigest()
        assert security.sha256_hex(data) == expected_sha

    def test_constant_time_eq_and_verify_csrf_token(self) -> None:
        assert security.constant_time_eq("abc-123", "abc-123") is True
        assert security.constant_time_eq("abc-123", "abc-124") is False
        assert security.constant_time_eq("café", "café") is True
        assert security.constant_time_eq("abc", None) is False  # type: ignore[arg-type]
        assert security.constant_time_eq(None, "abc") is False  # type: ignore[arg-type]

        token = security.generate_csrf_token()
        assert len(token) == 64
        assert security.verify_csrf_token(token, token) is True
        assert security.verify_csrf_token(token, "0" * 64) is False
        assert security.verify_csrf_token(token, None) is False
        assert security.verify_csrf_token(token, "") is False
        assert security.verify_csrf_token("", token) is False


class TestTotpVerification:
    def test_primary_verify_and_get_timecode_path(self) -> None:
        assert callable(getattr(pyotp.TOTP, "verify_and_get_timecode", None))
        secret = security.generate_totp_secret()
        base_step = _FIXED_TIME // _STEP_SECONDS

        code_now = _totp_at(secret, _FIXED_TIME)
        code_prev = _totp_at(secret, _FIXED_TIME - _STEP_SECONDS)
        code_next = _totp_at(secret, _FIXED_TIME + _STEP_SECONDS)
        code_old = _totp_at(secret, _FIXED_TIME - 2 * _STEP_SECONDS)

        assert security.verify_totp_code(secret, code_now, None, for_time=_FIXED_TIME) == base_step
        assert security.verify_totp_code(secret, code_prev, None, for_time=_FIXED_TIME) == base_step - 1
        assert security.verify_totp_code(secret, code_next, None, for_time=_FIXED_TIME) == base_step + 1
        assert security.verify_totp_code(secret, code_old, None, for_time=_FIXED_TIME) is None

        # Replay & older-step guards
        assert security.verify_totp_code(secret, code_now, base_step, for_time=_FIXED_TIME) is None
        assert security.verify_totp_code(secret, code_now, base_step + 1, for_time=_FIXED_TIME) is None
        assert security.verify_totp_code(secret, code_next, base_step, for_time=_FIXED_TIME) == base_step + 1

        # Whitespace inside 6-digit code accepted
        spaced = f"{code_now[:3]} {code_now[3:]}"
        assert security.verify_totp_code(secret, spaced, None, for_time=_FIXED_TIME) == base_step

    @pytest.mark.parametrize("bad_return", [None, True, False])
    def test_primary_path_none_and_bool_return_guards_cr001(
        self, monkeypatch: pytest.MonkeyPatch, bad_return: None | bool
    ) -> None:
        secret = security.generate_totp_secret()
        code_now = _totp_at(secret, _FIXED_TIME)
        monkeypatch.setattr(
            pyotp.TOTP,
            "verify_and_get_timecode",
            lambda self, otp, for_time=None, valid_window=0: bad_return,
        )
        assert security.verify_totp_code(secret, code_now, None, for_time=_FIXED_TIME) is None

    def test_primary_path_handles_value_and_type_errors(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        secret = security.generate_totp_secret()
        code_now = _totp_at(secret, _FIXED_TIME)

        def _raise_val(self, otp, for_time=None, valid_window=0):
            raise ValueError("bad otp")

        monkeypatch.setattr(pyotp.TOTP, "verify_and_get_timecode", _raise_val)
        assert security.verify_totp_code(secret, code_now, None, for_time=_FIXED_TIME) is None

    def test_forced_fallback_path_without_verify_and_get_timecode(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        secret = security.generate_totp_secret()
        base_step = _FIXED_TIME // _STEP_SECONDS
        code_now = _totp_at(secret, _FIXED_TIME)
        code_prev = _totp_at(secret, _FIXED_TIME - _STEP_SECONDS)
        code_next = _totp_at(secret, _FIXED_TIME + _STEP_SECONDS)
        code_outside = _totp_at(secret, _FIXED_TIME - 2 * _STEP_SECONDS)

        monkeypatch.setattr(pyotp.TOTP, "verify_and_get_timecode", None, raising=True)
        assert not callable(getattr(pyotp.TOTP(secret), "verify_and_get_timecode", None))

        assert security.verify_totp_code(secret, code_now, None, for_time=_FIXED_TIME) == base_step
        assert security.verify_totp_code(secret, code_prev, None, for_time=_FIXED_TIME) == base_step - 1
        assert security.verify_totp_code(secret, code_next, None, for_time=_FIXED_TIME) == base_step + 1
        assert security.verify_totp_code(secret, code_outside, None, for_time=_FIXED_TIME) is None

        # Replay & older-step guards on fallback path
        assert security.verify_totp_code(secret, code_now, base_step, for_time=_FIXED_TIME) is None
        assert security.verify_totp_code(secret, code_prev, base_step, for_time=_FIXED_TIME) is None

    @pytest.mark.parametrize(
        "bad_code",
        ["", "12345", "1234567", "abcdef", "12 34 5", "\uff11\uff12\uff13\uff14\uff15\uff16", None],
    )
    def test_malformed_totp_codes_rejected(self, bad_code: str | None) -> None:
        secret = security.generate_totp_secret()
        assert (
            security.verify_totp_code(secret, bad_code, None, for_time=_FIXED_TIME)  # type: ignore[arg-type]
            is None
        )

    def test_invalid_valid_window_raises_value_error(self) -> None:
        secret = security.generate_totp_secret()
        with pytest.raises(ValueError):
            security.verify_totp_code(secret, "123456", None, valid_window=-1)
        with pytest.raises(ValueError):
            security.verify_totp_code(secret, "123456", None, valid_window=True)  # type: ignore[arg-type]


class TestRecoveryCodes:
    def test_generate_10_unique_80bit_crockford_codes(self) -> None:
        codes = security.generate_recovery_codes()
        assert len(codes) == 10
        assert len(set(codes)) == 10
        pattern = re.compile(r"^[0-9A-HJKMNP-TV-Z]{4}(?:-[0-9A-HJKMNP-TV-Z]{4}){3}$")
        for code in codes:
            assert pattern.fullmatch(code), f"Unexpected recovery code format: {code}"

    def test_normalize_lookalikes_and_domain_separated_hash(self) -> None:
        canonical = "0123-4567-89AB-CDEF"
        messy = "o123 i567 l9ab-cdef"
        normalized = security.normalize_recovery_code(messy)
        assert normalized == "0123156719ABCDEF"

        assert security.normalize_recovery_code("oIL0-0000-0000-0000") == "0110000000000000"
        assert security.normalize_recovery_code(canonical) == "0123456789ABCDEF"

        digest = security.hash_recovery_code(canonical, _VALID_SECRET)
        expected = security.hmac_sha256_hex(_VALID_SECRET, "recovery:0123456789ABCDEF")
        raw_digest = security.hmac_sha256_hex(_VALID_SECRET, "0123456789ABCDEF")
        assert digest == expected
        assert digest != raw_digest

        with pytest.raises(ValueError):
            security.normalize_recovery_code("TOO-SHORT")
        with pytest.raises(ValueError):
            security.normalize_recovery_code("UUUU-UUUU-UUUU-UUUU")


class TestHostApiKeysAndRotation:
    def test_generate_parse_and_hash_host_api_key(self) -> None:
        prefix, raw_key = security.generate_host_api_key()
        assert re.fullmatch(r"^[0-9a-f]{12}$", prefix)
        assert re.fullmatch(r"^asof_hk_[0-9a-f]{12}_[A-Za-z0-9_-]{43}$", raw_key)
        assert security.parse_host_api_key(raw_key) == (prefix, raw_key)

        assert security.parse_host_api_key("asof_hk_badprefix_short") is None
        assert security.parse_host_api_key(f"asof_hk_{prefix.upper()}_{'a' * 43}") is None
        assert security.parse_host_api_key(None) is None

        key_hash = security.hash_host_api_key(raw_key, _VALID_SECRET)
        assert key_hash == security.hmac_sha256_hex(_VALID_SECRET, f"host_api_key:{raw_key}")
        assert key_hash != security.hmac_sha256_hex(_VALID_SECRET, raw_key)

    def test_is_key_rotation_due_boundary_89_vs_90_days(self) -> None:
        base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        created_iso = base.isoformat().replace("+00:00", "Z")

        assert security.is_key_rotation_due(created_iso, 90, now=base + timedelta(days=89)) is False
        assert (
            security.is_key_rotation_due(
                created_iso, 90, now=base + timedelta(days=89, hours=23, minutes=59, seconds=59)
            )
            is False
        )
        assert security.is_key_rotation_due(created_iso, 90, now=base + timedelta(days=90)) is True
        assert security.is_key_rotation_due(created_iso, 90, now=base + timedelta(days=91)) is True

        with pytest.raises(ValueError):
            security.is_key_rotation_due(created_iso, 0, now=base)


class TestProxyIpAndSecureCookie:
    def test_extract_client_ip_untrusted_and_trusted_proxies(self) -> None:
        # Untrusted peer ignores X-Forwarded-For completely
        assert (
            security.extract_client_ip("203.0.113.9", "198.51.100.1", ["10.0.0.0/8"])
            == "203.0.113.9"
        )
        # Trusted proxy uses rightmost untrusted IP, ignoring spoofed leftmost value
        assert (
            security.extract_client_ip(
                "10.0.0.5",
                "1.2.3.4, 198.51.100.42",
                ["10.0.0.0/8"],
            )
            == "198.51.100.42"
        )
        # Multi-hop trusted proxies walked right-to-left
        assert (
            security.extract_client_ip(
                "127.0.0.1",
                "5.6.7.8, 198.51.100.7, 10.1.2.3, 172.16.0.9",
                ["127.0.0.1", "10.0.0.0/8", "172.16.0.0/12"],
            )
            == "198.51.100.7"
        )
        # Invalid tokens skipped safely
        assert (
            security.extract_client_ip(
                "10.0.0.5",
                "198.51.100.9, garbage, not-an-ip",
                ["10.0.0.0/8"],
            )
            == "198.51.100.9"
        )
        # All-trusted or missing XFF falls back to remote_ip
        assert (
            security.extract_client_ip("10.0.0.5", "10.0.0.2, 10.0.0.3", ["10.0.0.0/8"])
            == "10.0.0.5"
        )
        assert security.extract_client_ip("10.0.0.5", "", ["10.0.0.0/8"]) == "10.0.0.5"

    @pytest.mark.parametrize(
        ("mode", "scheme", "remote", "xfp", "trusted", "expected"),
        [
            ("true", "http", "203.0.113.1", None, [], True),
            ("false", "https", "203.0.113.1", "https", ["203.0.113.1"], False),
            ("auto", "https", "203.0.113.1", None, [], True),
            ("auto", "http", "203.0.113.1", "https", ["10.0.0.0/8"], False),
            ("auto", "http", "10.0.0.2", "https", ["10.0.0.0/8"], True),
            ("auto", "http", "10.0.0.2", "http", ["10.0.0.0/8"], False),
            ("auto", "http", "10.0.0.2", "http, https", ["10.0.0.0/8"], True),
            ("auto", "http", "10.0.0.2", "https, http", ["10.0.0.0/8"], False),
            ("auto", "http", "10.0.0.2", "", ["10.0.0.0/8"], False),
        ],
    )
    def test_should_set_secure_cookie_modes(
        self,
        mode: str,
        scheme: str,
        remote: str,
        xfp: str | None,
        trusted: list[str],
        expected: bool,
    ) -> None:
        assert (
            security.should_set_secure_cookie(mode, scheme, remote, xfp, trusted)
            is expected
        )

    def test_should_set_secure_cookie_invalid_mode_raises(self) -> None:
        with pytest.raises(ValueError):
            security.should_set_secure_cookie("invalid", "https", "127.0.0.1", None, [])


# ---------------------------------------------------------------------------
# 3. Static CSS / JS / Template / Font Invariants (G2-D4-I-01, G3-D4-I-01, REQ-11..13)
# ---------------------------------------------------------------------------


class TestStaticDesignAndSecurityInvariants:
    def test_tokens_css_defines_all_dark_and_light_design_s2_variables(self) -> None:
        css = _TOKENS_CSS.read_text(encoding="utf-8")
        dark_vars = _extract_css_vars(_extract_css_block(css, '[data-theme="dark"]'))
        light_vars = _extract_css_vars(_extract_css_block(css, '[data-theme="light"]'))

        for var_name, expected_hex in _DARK_TOKENS_DESIGN_S2.items():
            assert var_name in dark_vars, f"Missing dark token {var_name}"
            assert dark_vars[var_name].upper() == expected_hex.upper()

        for var_name, expected_hex in _LIGHT_TOKENS_DESIGN_S2.items():
            assert var_name in light_vars, f"Missing light token {var_name}"
            assert light_vars[var_name].upper() == expected_hex.upper()

    def test_tokens_css_binds_dark_inputs_and_autofill_to_canvas_141312(self) -> None:
        css = _strip_css_comments(_TOKENS_CSS.read_text(encoding="utf-8"))
        dark_vars = _extract_css_vars(_extract_css_block(css, '[data-theme="dark"]'))
        assert dark_vars["--asof-bg-canvas"].upper() == "#141312"

        dark_input_block = _extract_css_block(css, '[data-theme="dark"] input,')
        assert "background-color: var(--asof-bg-canvas);" in dark_input_block

        autofill_block = _extract_css_block(css, '[data-theme="dark"] input:-webkit-autofill')
        assert "0 0 0 1000px var(--asof-bg-canvas) inset" in autofill_block

    def test_tokens_css_references_3_valid_local_woff2_fonts(self) -> None:
        css = _TOKENS_CSS.read_text(encoding="utf-8")
        for font_name in _EXPECTED_FONTS:
            assert f"/static/fonts/{font_name}" in css
            font_path = _FONTS_DIR / font_name
            assert font_path.is_file(), f"Missing font file {font_path}"
            header = font_path.read_bytes()[:4]
            assert header == b"wOF2", f"{font_name} does not start with wOF2 signature"
            assert font_path.stat().st_size > 1024

    def test_zero_external_cdn_links_and_zero_pink_rose_tokens(self) -> None:
        css = _TOKENS_CSS.read_text(encoding="utf-8")
        js = _THEME_TOGGLE_JS.read_text(encoding="utf-8")
        templates = {
            name: (_TEMPLATES_DIR / name).read_text(encoding="utf-8")
            for name in ("auth_base.html", "setup.html", "login.html")
        }
        all_assets = {"tokens.css": css, "theme-toggle.js": js, **templates}

        for asset_name, content in all_assets.items():
            lowered = content.lower()
            assert "http://" not in lowered, f"External http:// URL found in {asset_name}"
            assert "https://" not in lowered, f"External https:// URL found in {asset_name}"
            assert "fonts.googleapis" not in lowered, f"Google Fonts CDN found in {asset_name}"
            assert "unpkg" not in lowered, f"unpkg CDN found in {asset_name}"
            assert "jsdelivr" not in lowered, f"jsDelivr CDN found in {asset_name}"
            assert "@import" not in lowered, f"@import rule found in {asset_name}"

            for pattern in _FORBIDDEN_PINK_ROSE_PATTERNS:
                assert (
                    re.search(pattern, lowered) is None
                ), f"Forbidden pink/rose token {pattern!r} found in {asset_name}"

    def test_templates_and_js_have_zero_inline_styles_handlers_and_internal_terms(self) -> None:
        js = _THEME_TOGGLE_JS.read_text(encoding="utf-8")
        js_no_comments = _strip_js_comments(js)
        assert "eval(" not in js_no_comments
        assert "innerHTML" not in js_no_comments
        for pattern in _INTERNAL_TERM_PATTERNS:
            assert (
                re.search(pattern, js.lower()) is None
            ), f"Internal term {pattern!r} found in theme-toggle.js"

        for name in ("auth_base.html", "setup.html", "login.html"):
            content = (_TEMPLATES_DIR / name).read_text(encoding="utf-8")
            assert re.search(r"\bstyle\s*=", content, flags=re.IGNORECASE) is None, (
                f"Inline style attribute found in {name}"
            )
            assert re.search(r"\bon[a-z]+\s*=", content, flags=re.IGNORECASE) is None, (
                f"Inline event handler attribute found in {name}"
            )
            for pattern in _INTERNAL_TERM_PATTERNS:
                assert (
                    re.search(pattern, content.lower()) is None
                ), f"Internal term {pattern!r} found in {name}"

    def test_auth_base_exact_single_prepaint_script_matches_csp_hash(self) -> None:
        auth_base = (_TEMPLATES_DIR / "auth_base.html").read_text(encoding="utf-8")
        exact_tag = "<script>{{ prepaint_theme_script | safe }}</script>"
        assert auth_base.count(exact_tag) == 1

        # Only that single inline <script> tag is allowed; all others must use src=
        script_tags = re.findall(r"<script\b[^>]*>.*?</script>", auth_base, flags=re.DOTALL | re.IGNORECASE)
        assert len(script_tags) == 2
        inline_tags = [tag for tag in script_tags if not re.search(r"\bsrc=", tag, flags=re.IGNORECASE)]
        assert inline_tags == [exact_tag]

        # Ensure CSP header embeds the exact SHA-256 hash of PREPAINT_THEME_SCRIPT
        digest = base64.b64encode(
            hashlib.sha256(main.PREPAINT_THEME_SCRIPT.encode("utf-8")).digest()
        ).decode("ascii")
        assert digest == main.PREPAINT_THEME_SCRIPT_SHA256
        assert f"'sha256-{digest}'" in main.CONTENT_SECURITY_POLICY
        assert "script-src 'self'" in main.CONTENT_SECURITY_POLICY
        assert "unsafe-inline" not in main.CONTENT_SECURITY_POLICY
        assert "unsafe-eval" not in main.CONTENT_SECURITY_POLICY

        # Verify child templates introduce zero inline <script> tags
        for child_name in ("setup.html", "login.html"):
            child_html = (_TEMPLATES_DIR / child_name).read_text(encoding="utf-8")
            assert "<script" not in child_html.lower()


# --- Layer 3 SQLite WAL & FastAPI Integration Tests ---

import asyncio
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
from fastapi.testclient import TestClient

from asof_monitor.db import DatabaseManager, DatabasePathError
from asof_monitor.routers import auth as auth_router

_EXPECTED_TABLES_14 = frozenset(
    {
        "schema_migrations",
        "roles",
        "users",
        "sessions",
        "recovery_codes",
        "host_api_keys",
        "machines",
        "jobs",
        "runs",
        "discovered_candidates",
        "alert_webhooks",
        "instance_settings",
        "audit_logs",
        "rate_limit_buckets",
    }
)

_EXPECTED_INDEXES_3 = frozenset(
    {
        "idx_runs_job_recorded",
        "idx_sessions_expires",
        "idx_candidates_state",
    }
)


def _l3_settings(db_path: Path, **overrides: str) -> config.Settings:
    env = {
        "ASOF_ENV": "production",
        "ASOF_DB_PATH": str(db_path),
        "ASOF_SECRET_KEY": _VALID_SECRET,
        "ASOF_COOKIE_SECURE": "false",
        **overrides,
    }
    return config.load_settings(env)


def _l3_csrf(html_text: str) -> str:
    match = re.search(
        r'name="csrf_token"\s+value="([0-9a-f]{64})"',
        html_text,
    )
    assert match is not None, f"CSRF token input not found in HTML: {html_text[:400]!r}"
    return match.group(1)


def _l3_alert_text(html_text: str) -> str:
    match = re.search(r'role="alert"[^>]*>(.*?)</', html_text, flags=re.DOTALL)
    assert match is not None, f"Alert element not found in HTML: {html_text[:400]!r}"
    return html.unescape(match.group(1)).strip()


def _l3_seed_user(
    db_path: Path,
    *,
    username: str,
    password: str,
    role_id: str = "admin",
    mfa_enabled: int = 0,
    totp_secret: str | None = None,
    last_used_totp_step: int | None = None,
    is_active: int = 1,
    password_hash: str | None = None,
    recovery_codes: list[str] | None = None,
) -> int:
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    pw_hash = password_hash if password_hash is not None else security.hash_password(password)
    totp_enc = (
        security.encrypt_secret(totp_secret, _VALID_SECRET, purpose="totp")
        if totp_secret is not None
        else None
    )
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("BEGIN IMMEDIATE;")
        cur = conn.execute(
            """
            INSERT INTO users (
                username, password_hash, role_id, mfa_enabled,
                totp_secret_enc, last_used_totp_step, is_active, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                username,
                pw_hash,
                role_id,
                mfa_enabled,
                totp_enc,
                last_used_totp_step,
                is_active,
                now_iso,
                now_iso,
            ),
        )
        user_id = int(cur.lastrowid)
        conn.execute(
            """
            INSERT OR IGNORE INTO instance_settings (
                id, instance_name, display_timezone,
                default_first_run_buffer_hrs, default_mute_hours, updated_at
            )
            VALUES (1, 'ASOF Monitor', 'UTC', 24, 8, ?)
            """,
            (now_iso,),
        )
        if recovery_codes:
            security.store_recovery_codes(conn, user_id, recovery_codes, _VALID_SECRET)
        conn.execute("COMMIT;")
        return user_id
    finally:
        conn.close()


def _l3_query_one(db_path: Path, sql: str, params: tuple[object, ...] = ()) -> sqlite3.Row | None:
    conn = sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True)
    try:
        conn.row_factory = sqlite3.Row
        return conn.execute(sql, params).fetchone()
    finally:
        conn.close()


def _l3_query_all(db_path: Path, sql: str, params: tuple[object, ...] = ()) -> list[sqlite3.Row]:
    conn = sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True)
    try:
        conn.row_factory = sqlite3.Row
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def _l3_wrong_totp_code(secret: str, ref_time: int) -> str:
    totp = pyotp.TOTP(secret)
    valid_codes = {
        totp.at(ref_time - _STEP_SECONDS),
        totp.at(ref_time),
        totp.at(ref_time + _STEP_SECONDS),
    }
    for candidate in range(1_000_000):
        code = f"{candidate:06d}"
        if code not in valid_codes:
            return code
    raise AssertionError("Unable to find invalid TOTP code")


def _l3_setup_admin(client: TestClient, username: str = "admin_one", password: str = "correct-horse-battery!") -> None:
    get_resp = client.get("/setup")
    assert get_resp.status_code == 200
    csrf = _l3_csrf(get_resp.text)
    post_resp = client.post(
        "/setup",
        data={
            "username": username,
            "password": password,
            "password_confirm": password,
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert post_resp.status_code == 303
    assert post_resp.headers["location"] == "/"


def _l3_login(client: TestClient, username: str, password: str) -> httpx.Response:
    get_resp = client.get("/login")
    assert get_resp.status_code == 200
    csrf = _l3_csrf(get_resp.text)
    return client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": csrf},
        follow_redirects=False,
    )


def _l3_cookie_headers(response: httpx.Response, cookie_name: str) -> list[str]:
    return [
        hdr
        for hdr in response.headers.get_list("set-cookie")
        if hdr.startswith(f"{cookie_name}=")
    ]


import html  # noqa: E402


# ---------------------------------------------------------------------------
# TC-1: RBAC DDL, db.py WAL, Path/Symlink Guards, Retention & Atomic /setup
# ---------------------------------------------------------------------------


class TestTC1DatabaseAndSetup:
    async def test_init_db_schema_seeds_indexes_pragmas_and_modes(self, tmp_path: Path) -> None:
        db_dir = tmp_path / "secure_store"
        db_dir.mkdir(mode=0o755)
        db_path = db_dir / "asof.db"
        db = DatabaseManager(db_path)

        applied = db.init_db()
        assert applied == ["001_initial"]
        assert db.init_db() == []

        assert stat.S_IMODE(os.lstat(db_dir).st_mode) == 0o700
        assert stat.S_IMODE(os.lstat(db_path).st_mode) == 0o600

        with db.read_conn() as conn:
            tables = {
                str(r["name"])
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            }
            assert len(tables) == 14
            assert tables == _EXPECTED_TABLES_14

            roles = {str(r["id"]) for r in conn.execute("SELECT id FROM roles").fetchall()}
            assert roles == {"admin", "operator"}

            indexes = {
                str(r["name"])
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            }
            assert len(indexes) == 3
            assert indexes == _EXPECTED_INDEXES_3

            assert str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower() == "wal"
            assert int(conn.execute("PRAGMA busy_timeout").fetchone()[0]) == 5000
            assert int(conn.execute("PRAGMA foreign_keys").fetchone()[0]) == 1
            assert int(conn.execute("PRAGMA query_only").fetchone()[0]) == 1

        async with db.write_tx() as conn:
            assert str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower() == "wal"
            assert int(conn.execute("PRAGMA busy_timeout").fetchone()[0]) == 5000
            assert int(conn.execute("PRAGMA foreign_keys").fetchone()[0]) == 1
            conn.execute(
                "INSERT INTO instance_settings (id, updated_at) VALUES (1, '2026-01-01T00:00:00Z')"
            )
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO instance_settings (id, updated_at) VALUES (2, '2026-01-01T00:00:00Z')"
                )

    def test_db_refuses_symlinks_via_lstat(self, tmp_path: Path) -> None:
        real_dir = tmp_path / "real_dir"
        real_dir.mkdir(mode=0o700)
        real_db = real_dir / "target.db"
        real_db.write_bytes(b"")

        # Symlinked DB file
        link_db = tmp_path / "link.db"
        link_db.symlink_to(real_db)
        with pytest.raises(DatabasePathError):
            DatabaseManager(link_db).init_db()

        # Symlinked parent directory
        link_dir = tmp_path / "link_dir"
        link_dir.symlink_to(real_dir)
        with pytest.raises(DatabasePathError):
            DatabaseManager(link_dir / "nested.db").init_db()

        # Symlinked -wal sidecar file
        real_sidecar_dir = tmp_path / "sidecar_dir"
        real_sidecar_dir.mkdir(mode=0o700)
        db_file = real_sidecar_dir / "asof.db"
        real_wal_target = tmp_path / "other.wal"
        real_wal_target.write_bytes(b"")
        Path(f"{db_file}-wal").symlink_to(real_wal_target)
        with pytest.raises(DatabasePathError):
            DatabaseManager(db_file).init_db()

    def test_prune_guard_mode_rw_does_not_recreate_missing_db(self, tmp_path: Path) -> None:
        data_dir = tmp_path / "prune_missing"
        data_dir.mkdir(mode=0o700)
        missing_db = data_dir / "nonexistent.db"

        with pytest.raises(DatabasePathError):
            DatabaseManager(missing_db).prune_retention_data()
        assert not missing_db.exists()

        # Confirm SQLite ?mode=rw itself also refuses to create a missing file
        with pytest.raises(sqlite3.OperationalError):
            sqlite3.connect(f"{missing_db.as_uri()}?mode=rw", uri=True)
        assert not missing_db.exists()

        # Confirm missing parent directory is not created either
        missing_nested = tmp_path / "no_such_parent" / "nonexistent.db"
        with pytest.raises(DatabasePathError):
            DatabaseManager(missing_nested).prune_retention_data()
        assert not missing_nested.parent.exists()

    def test_prune_retention_data_runs_audit_sessions_and_buckets(self, tmp_path: Path) -> None:
        db_path = tmp_path / "retention" / "asof.db"
        db = DatabaseManager(db_path, run_retention_days=30, audit_retention_days=90)
        db.init_db()
        user_id = _l3_seed_user(db_path, username="ret_admin", password="strong-password-1234")

        ref_now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
        now_ts = int(ref_now.timestamp())

        def _iso(dt: datetime) -> str:
            return dt.isoformat().replace("+00:00", "Z")

        conn = sqlite3.connect(str(db_path), isolation_level=None)
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("BEGIN IMMEDIATE;")
            m_cur = conn.execute(
                """
                INSERT INTO machines (machine_slug, display_name, first_seen_at, last_seen_at)
                VALUES ('node-a', 'Node A', ?, ?)
                """,
                (_iso(ref_now), _iso(ref_now)),
            )
            machine_id = int(m_cur.lastrowid)
            j_cur = conn.execute(
                """
                INSERT INTO jobs (machine_id, job_slug, display_name, schedule_expr, created_at)
                VALUES (?, 'nightly-sync', 'Nightly Sync', '0 0 * * *', ?)
                """,
                (machine_id, _iso(ref_now)),
            )
            job_id = int(j_cur.lastrowid)

            # Runs: 31d old (delete) vs 29d old (keep)
            conn.execute(
                """
                INSERT INTO runs (job_id, status, started_at, recorded_at)
                VALUES (?, 'succeeded', ?, ?), (?, 'failed', ?, ?)
                """,
                (
                    job_id,
                    _iso(ref_now - timedelta(days=31)),
                    _iso(ref_now - timedelta(days=31)),
                    job_id,
                    _iso(ref_now - timedelta(days=29)),
                    _iso(ref_now - timedelta(days=29)),
                ),
            )

            # Audit logs: 91d old (redact IP) vs 89d old (keep IP)
            conn.execute(
                """
                INSERT INTO audit_logs (actor_user_id, event_type, client_ip, created_at)
                VALUES (?, 'old_evt', '203.0.113.10', ?), (?, 'new_evt', '203.0.113.20', ?)
                """,
                (
                    user_id,
                    _iso(ref_now - timedelta(days=91)),
                    user_id,
                    _iso(ref_now - timedelta(days=89)),
                ),
            )

            # Sessions: expired >24h ago (delete) vs expired 23h ago (keep)
            conn.execute(
                """
                INSERT INTO sessions (
                    id, user_id, csrf_token, auth_stage, created_at, expires_at, last_seen_at
                )
                VALUES (?, ?, 'a', 'authenticated', ?, ?, ?), (?, ?, 'b', 'authenticated', ?, ?, ?)
                """,
                (
                    "sess_old",
                    user_id,
                    _iso(ref_now - timedelta(hours=49)),
                    _iso(ref_now - timedelta(hours=25)),
                    _iso(ref_now - timedelta(hours=49)),
                    "sess_keep",
                    user_id,
                    _iso(ref_now - timedelta(hours=47)),
                    _iso(ref_now - timedelta(hours=23)),
                    _iso(ref_now - timedelta(hours=47)),
                ),
            )

            # Rate limit buckets: >24h old (delete) vs <24h old (keep)
            conn.execute(
                """
                INSERT INTO rate_limit_buckets (bucket_key, window_start, attempt_count)
                VALUES ('bucket_old', ?, 3), ('bucket_keep', ?, 2)
                """,
                (now_ts - 86401, now_ts - 86399),
            )
            conn.execute("COMMIT;")
        finally:
            conn.close()

        summary = db.prune_retention_data(now=ref_now)
        assert summary == {
            "runs_deleted": 1,
            "audit_ips_redacted": 1,
            "sessions_deleted": 1,
            "rate_buckets_deleted": 1,
        }

        assert len(_l3_query_all(db_path, "SELECT id FROM runs")) == 1
        old_audit = _l3_query_one(db_path, "SELECT client_ip FROM audit_logs WHERE event_type = 'old_evt'")
        new_audit = _l3_query_one(db_path, "SELECT client_ip FROM audit_logs WHERE event_type = 'new_evt'")
        assert old_audit is not None and old_audit["client_ip"] is None
        assert new_audit is not None and new_audit["client_ip"] == "203.0.113.20"
        assert [str(r["id"]) for r in _l3_query_all(db_path, "SELECT id FROM sessions")] == ["sess_keep"]
        assert [str(r["bucket_key"]) for r in _l3_query_all(db_path, "SELECT bucket_key FROM rate_limit_buckets")] == [
            "bucket_keep"
        ]

    def test_fresh_instance_redirects_and_healthz(self, tmp_path: Path) -> None:
        app = main.create_app(_l3_settings(tmp_path / "fresh" / "asof.db"))
        with TestClient(app) as client:
            for path in ("/", "/admin", "/wiki"):
                resp = client.get(path, follow_redirects=False)
                assert resp.status_code == 303
                assert resp.headers["location"] == "/setup"

            health = client.get("/healthz")
            assert health.status_code == 200
            assert health.json() == {"status": "ok"}

    def test_post_setup_csrf_validation_success_and_repeat_rejected(self, tmp_path: Path) -> None:
        db_path = tmp_path / "setup" / "asof.db"
        app = main.create_app(_l3_settings(db_path))
        with TestClient(app) as client:
            get_resp = client.get("/setup")
            assert get_resp.status_code == 200
            assert get_resp.headers["cache-control"] == "no-store"
            csrf = _l3_csrf(get_resp.text)

            # Missing CSRF -> 403
            r_missing_csrf = client.post(
                "/setup",
                data={
                    "username": "admin_one",
                    "password": "correct-horse-battery!",
                    "password_confirm": "correct-horse-battery!",
                },
                follow_redirects=False,
            )
            assert r_missing_csrf.status_code == 403

            # Bad CSRF -> 403
            r_bad_csrf = client.post(
                "/setup",
                data={
                    "username": "admin_one",
                    "password": "correct-horse-battery!",
                    "password_confirm": "correct-horse-battery!",
                    "csrf_token": "0" * 64,
                },
                follow_redirects=False,
            )
            assert r_bad_csrf.status_code == 403

            # Weak password (<12 chars) -> 422
            r_weak = client.post(
                "/setup",
                data={
                    "username": "admin_one",
                    "password": "short-pw!",
                    "password_confirm": "short-pw!",
                    "csrf_token": csrf,
                },
                follow_redirects=False,
            )
            assert r_weak.status_code == 422

            # Password mismatch -> 422
            r_mismatch = client.post(
                "/setup",
                data={
                    "username": "admin_one",
                    "password": "correct-horse-battery!",
                    "password_confirm": "different-horse-battery!",
                    "csrf_token": csrf,
                },
                follow_redirects=False,
            )
            assert r_mismatch.status_code == 422

            # Valid setup -> 303 /
            r_ok = client.post(
                "/setup",
                data={
                    "username": "admin_one",
                    "password": "correct-horse-battery!",
                    "password_confirm": "correct-horse-battery!",
                    "csrf_token": csrf,
                },
                follow_redirects=False,
            )
            assert r_ok.status_code == 303
            assert r_ok.headers["location"] == "/"
            assert r_ok.headers["cache-control"] == "no-store"
            assert r_ok.headers["pragma"] == "no-cache"

            sess_cookies = _l3_cookie_headers(r_ok, security.SESSION_COOKIE_NAME)
            assert len(sess_cookies) == 1
            cookie_hdr_lower = sess_cookies[0].lower()
            assert "httponly" in cookie_hdr_lower
            assert "samesite=lax" in cookie_hdr_lower

            user_row = _l3_query_one(db_path, "SELECT * FROM users")
            assert user_row is not None
            assert user_row["username"] == "admin_one"
            assert user_row["role_id"] == "admin"
            assert int(user_row["mfa_enabled"]) == 0
            assert int(user_row["is_active"]) == 1
            assert str(user_row["password_hash"]).startswith("$argon2id$")

            settings_row = _l3_query_one(db_path, "SELECT id FROM instance_settings WHERE id = 1")
            assert settings_row is not None

            audit_row = _l3_query_one(
                db_path,
                "SELECT event_type, actor_user_id, target_ref FROM audit_logs WHERE event_type = 'setup_completed'",
            )
            assert audit_row is not None
            assert int(audit_row["actor_user_id"]) == int(user_row["id"])
            assert audit_row["target_ref"] == "admin_one"

            # Repeat POST /setup -> 403
            r_repeat = client.post(
                "/setup",
                data={
                    "username": "attacker",
                    "password": "another-strong-password!",
                    "password_confirm": "another-strong-password!",
                    "csrf_token": csrf,
                },
                follow_redirects=False,
            )
            assert r_repeat.status_code == 403
            assert len(_l3_query_all(db_path, "SELECT id FROM users")) == 1

    async def test_concurrent_setup_race_asyncio_gather(self, tmp_path: Path) -> None:
        db_path = tmp_path / "race_async" / "asof.db"
        app = main.create_app(_l3_settings(db_path))
        app.state.db.init_db()

        # Synchronize both coroutines past the pre-check has_any_user() before write_tx
        orig_write_tx = app.state.db.write_tx
        arrived = 0
        both_ready = asyncio.Event()

        from contextlib import asynccontextmanager

        @asynccontextmanager
        async def _barrier_write_tx():
            nonlocal arrived
            arrived += 1
            if arrived == 2:
                both_ready.set()
            await both_ready.wait()
            async with orig_write_tx() as conn:
                yield conn

        app.state.db.write_tx = _barrier_write_tx

        transport = httpx.ASGITransport(app=app)
        async with (
            httpx.AsyncClient(transport=transport, base_url="http://testserver") as c1,
            httpx.AsyncClient(transport=transport, base_url="http://testserver") as c2,
        ):
            g1, g2 = await asyncio.gather(c1.get("/setup"), c2.get("/setup"))
            assert g1.status_code == 200 and g2.status_code == 200
            csrf1, csrf2 = _l3_csrf(g1.text), _l3_csrf(g2.text)

            r1, r2 = await asyncio.gather(
                c1.post(
                    "/setup",
                    data={
                        "username": "first_admin",
                        "password": "first-strong-password!",
                        "password_confirm": "first-strong-password!",
                        "csrf_token": csrf1,
                    },
                    follow_redirects=False,
                ),
                c2.post(
                    "/setup",
                    data={
                        "username": "second_admin",
                        "password": "second-strong-password!",
                        "password_confirm": "second-strong-password!",
                        "csrf_token": csrf2,
                    },
                    follow_redirects=False,
                ),
            )

        assert sorted((r1.status_code, r2.status_code)) == [303, 403]
        assert len(_l3_query_all(db_path, "SELECT id FROM users")) == 1

    def test_concurrent_setup_race_threadpool_two_apps(self, tmp_path: Path) -> None:
        db_path = tmp_path / "race_threads" / "asof.db"
        DatabaseManager(db_path).init_db()
        app1 = main.create_app(_l3_settings(db_path))
        app2 = main.create_app(_l3_settings(db_path))
        barrier = threading.Barrier(2, timeout=5.0)

        def _worker(app_inst, username: str) -> int:
            with TestClient(app_inst) as client:
                csrf = _l3_csrf(client.get("/setup").text)
                barrier.wait()
                resp = client.post(
                    "/setup",
                    data={
                        "username": username,
                        "password": "concurrent-strong-password!",
                        "password_confirm": "concurrent-strong-password!",
                        "csrf_token": csrf,
                    },
                    follow_redirects=False,
                )
                return resp.status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_worker, app1, "thread_admin_1")
            f2 = pool.submit(_worker, app2, "thread_admin_2")
            statuses = sorted((f1.result(timeout=15), f2.result(timeout=15)))

        assert statuses == [303, 403]
        assert len(_l3_query_all(db_path, "SELECT id FROM users")) == 1


# ---------------------------------------------------------------------------
# TC-2: Route-Guard Matrix, Session Rotation, Logout CSRF & Argon2id Rehash
# ---------------------------------------------------------------------------


class TestTC2RouteGuardMatrixAndSessionSecurity:
    def test_route_guard_matrix_all_states(self, tmp_path: Path) -> None:
        # 1. Unprovisioned state
        fresh_app = main.create_app(_l3_settings(tmp_path / "matrix_fresh" / "asof.db"))
        with TestClient(fresh_app) as client:
            assert client.get("/setup", follow_redirects=False).status_code == 200
            for path in ("/login", "/", "/admin", "/wiki"):
                resp = client.get(path, follow_redirects=False)
                assert resp.status_code == 303, f"Unprovisioned {path}"
                assert resp.headers["location"] == "/setup"
            for path in ("/login/mfa", "/login/recovery"):
                resp = client.get(path, follow_redirects=False)
                assert resp.status_code == 303, f"Unprovisioned {path}"
                assert resp.headers["location"] == "/login"
            assert client.get("/healthz").json() == {"status": "ok"}

        # Provisioned app with admin (MFA enabled) and operator (MFA disabled)
        db_path = tmp_path / "matrix_prov" / "asof.db"
        app = main.create_app(_l3_settings(db_path))
        totp_secret = security.generate_totp_secret()
        pw = "matrix-strong-password!"
        with TestClient(app) as unauth:
            _l3_seed_user(
                db_path,
                username="admin_mfa",
                password=pw,
                role_id="admin",
                mfa_enabled=1,
                totp_secret=totp_secret,
            )
            _l3_seed_user(
                db_path,
                username="operator_user",
                password=pw,
                role_id="operator",
                mfa_enabled=0,
            )

            # 2. Unauthenticated state
            for path in ("/setup", "/login/mfa", "/login/recovery", "/", "/admin", "/wiki"):
                resp = unauth.get(path, follow_redirects=False)
                assert resp.status_code == 303, f"Unauthenticated {path}"
                assert resp.headers["location"] == "/login"
            assert unauth.get("/login", follow_redirects=False).status_code == 200
            assert unauth.get("/healthz").json() == {"status": "ok"}

        # 3. pending_mfa state
        with TestClient(app) as pending_client:
            r_step1 = _l3_login(pending_client, "admin_mfa", pw)
            assert r_step1.status_code == 303
            assert r_step1.headers["location"] == "/login/mfa"

            assert pending_client.get("/login/mfa", follow_redirects=False).status_code == 200
            assert pending_client.get("/login/recovery", follow_redirects=False).status_code == 200
            for path in ("/login", "/"):
                resp = pending_client.get(path, follow_redirects=False)
                assert resp.status_code == 303, f"pending_mfa {path}"
                assert resp.headers["location"] == "/login/mfa"
            for path in ("/setup", "/admin", "/wiki"):
                resp = pending_client.get(path, follow_redirects=False)
                assert resp.status_code == 303, f"pending_mfa {path}"
                assert resp.headers["location"] == "/login"
            assert pending_client.get("/healthz").json() == {"status": "ok"}

        # 4. operator authenticated state
        with TestClient(app) as op_client:
            r_op = _l3_login(op_client, "operator_user", pw)
            assert r_op.status_code == 303
            assert r_op.headers["location"] == "/"

            for path in ("/setup", "/login", "/login/mfa", "/login/recovery"):
                resp = op_client.get(path, follow_redirects=False)
                assert resp.status_code == 303, f"operator {path}"
                assert resp.headers["location"] == "/"
            dash = op_client.get("/", follow_redirects=False)
            assert dash.status_code == 200
            assert op_client.get("/wiki", follow_redirects=False).status_code == 200
            assert op_client.get("/admin", follow_redirects=False).status_code == 403
            assert op_client.get("/healthz").json() == {"status": "ok"}

            # Dashboard `/` must contain zero MFA, recovery, or Host-API-Key controls
            dash_lower = dash.text.lower()
            for forbidden in (
                "/login/mfa",
                "/login/recovery",
                "recovery_code",
                "host_api_key",
                "host api key",
                "asof_hk_",
                "totp",
            ):
                assert forbidden not in dash_lower, f"Unexpected {forbidden!r} control on /"

        # 5. admin authenticated state
        with TestClient(app) as admin_client:
            r_s1 = _l3_login(admin_client, "admin_mfa", pw)
            assert r_s1.status_code == 303
            mfa_csrf = _l3_csrf(admin_client.get("/login/mfa").text)
            r_s2 = admin_client.post(
                "/login/mfa",
                data={"code": pyotp.TOTP(totp_secret).now(), "csrf_token": mfa_csrf},
                follow_redirects=False,
            )
            assert r_s2.status_code == 303
            assert r_s2.headers["location"] == "/"

            for path in ("/setup", "/login", "/login/mfa", "/login/recovery"):
                resp = admin_client.get(path, follow_redirects=False)
                assert resp.status_code == 303, f"admin {path}"
                assert resp.headers["location"] == "/"
            admin_dash = admin_client.get("/", follow_redirects=False)
            assert admin_dash.status_code == 200
            assert admin_client.get("/admin", follow_redirects=False).status_code == 200
            assert admin_client.get("/wiki", follow_redirects=False).status_code == 200
            assert admin_client.get("/healthz").json() == {"status": "ok"}

            admin_dash_lower = admin_dash.text.lower()
            for forbidden in (
                "/login/mfa",
                "/login/recovery",
                "recovery_code",
                "host_api_key",
                "host api key",
                "asof_hk_",
                "totp",
            ):
                assert forbidden not in admin_dash_lower, f"Unexpected {forbidden!r} control on /"

    def test_login_rotates_session_and_logout_validates_csrf(self, tmp_path: Path) -> None:
        db_path = tmp_path / "rotate" / "asof.db"
        app = main.create_app(_l3_settings(db_path))
        pw = "rotation-strong-password!"
        with TestClient(app) as client:
            _l3_setup_admin(client, "rot_admin", pw)
            old_raw = client.cookies.get(security.SESSION_COOKIE_NAME)
            assert old_raw is not None
            old_id = security.hash_session_token(old_raw)
            assert _l3_query_one(db_path, "SELECT id FROM sessions WHERE id = ?", (old_id,)) is not None

            # Supply preauth CSRF cookie alongside active session cookie to test rotation on POST /login
            preauth_token = security.generate_csrf_token()
            client.cookies.set(auth_router.PREAUTH_CSRF_COOKIE_NAME, preauth_token)
            r_relogin = client.post(
                "/login",
                data={"username": "rot_admin", "password": pw, "csrf_token": preauth_token},
                follow_redirects=False,
            )
            assert r_relogin.status_code == 303
            assert r_relogin.headers["location"] == "/"

            new_raw = client.cookies.get(security.SESSION_COOKIE_NAME)
            assert new_raw is not None and new_raw != old_raw
            new_id = security.hash_session_token(new_raw)
            assert new_id != old_id
            assert _l3_query_one(db_path, "SELECT id FROM sessions WHERE id = ?", (old_id,)) is None
            assert _l3_query_one(db_path, "SELECT id FROM sessions WHERE id = ?", (new_id,)) is not None

            logout_csrf = _l3_csrf(client.get("/").text)
            # Bad CSRF on /logout -> 403 and session preserved
            r_bad_logout = client.post(
                "/logout",
                data={"csrf_token": "0" * 64},
                follow_redirects=False,
            )
            assert r_bad_logout.status_code == 403
            assert _l3_query_one(db_path, "SELECT id FROM sessions WHERE id = ?", (new_id,)) is not None

            # Valid CSRF on /logout -> 303 /login, session deleted, cookie cleared
            r_logout = client.post(
                "/logout",
                data={"csrf_token": logout_csrf},
                follow_redirects=False,
            )
            assert r_logout.status_code == 303
            assert r_logout.headers["location"] == "/login"
            assert _l3_query_one(db_path, "SELECT id FROM sessions WHERE id = ?", (new_id,)) is None
            cleared_hdrs = _l3_cookie_headers(r_logout, security.SESSION_COOKIE_NAME)
            assert cleared_hdrs and ("max-age=0" in cleared_hdrs[0].lower() or '=""' in cleared_hdrs[0])

            after = client.get("/", follow_redirects=False)
            assert after.status_code == 303
            assert after.headers["location"] == "/login"

    def test_transparent_argon2id_rehash_on_login(self, tmp_path: Path) -> None:
        db_path = tmp_path / "rehash" / "asof.db"
        app = main.create_app(_l3_settings(db_path))
        pw = "rehash-strong-password!"
        weak_hash = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1).hash(pw)
        assert security.needs_rehash(weak_hash) is True

        with TestClient(app) as client:
            _l3_seed_user(db_path, username="legacy_admin", password=pw, password_hash=weak_hash)
            resp = _l3_login(client, "legacy_admin", pw)
            assert resp.status_code == 303
            assert resp.headers["location"] == "/"

            row = _l3_query_one(db_path, "SELECT password_hash FROM users WHERE username = 'legacy_admin'")
            assert row is not None
            upgraded_hash = str(row["password_hash"])
            assert upgraded_hash != weak_hash
            assert upgraded_hash.startswith("$argon2id$")
            assert security.needs_rehash(upgraded_hash) is False
            assert security.verify_password(upgraded_hash, pw) is True


# ---------------------------------------------------------------------------
# TC-3: /login Rate Limit, CSRF & Generic Errors
# ---------------------------------------------------------------------------


class TestTC3LoginRateLimitCsrfAndGenericErrors:
    def test_missing_user_dummy_verify_and_identical_generic_401(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        db_path = tmp_path / "generic" / "asof.db"
        app = main.create_app(_l3_settings(db_path))
        dummy_calls: list[str] = []
        real_dummy = auth_router.verify_dummy_password

        def _spy_dummy(password: str) -> None:
            dummy_calls.append(password)
            real_dummy(password)

        monkeypatch.setattr(auth_router, "verify_dummy_password", _spy_dummy)

        with TestClient(app) as client:
            _l3_seed_user(db_path, username="real_user", password="real-strong-password!")
            r_missing = _l3_login(client, "ghost_user", "wrong-password-1")
            r_wrong_pw = _l3_login(client, "real_user", "wrong-password-2")

            assert r_missing.status_code == 401
            assert r_wrong_pw.status_code == 401
            assert len(dummy_calls) == 1
            assert _l3_alert_text(r_missing.text) == "Invalid username or password."
            assert _l3_alert_text(r_wrong_pw.text) == "Invalid username or password."

    def test_login_bad_csrf_returns_403(self, tmp_path: Path) -> None:
        db_path = tmp_path / "login_csrf" / "asof.db"
        app = main.create_app(_l3_settings(db_path))
        with TestClient(app) as client:
            _l3_seed_user(db_path, username="csrf_user", password="csrf-strong-password!")
            assert client.get("/login").status_code == 200

            r_bad = client.post(
                "/login",
                data={
                    "username": "csrf_user",
                    "password": "csrf-strong-password!",
                    "csrf_token": "f" * 64,
                },
                follow_redirects=False,
            )
            assert r_bad.status_code == 403

            r_missing = client.post(
                "/login",
                data={"username": "csrf_user", "password": "csrf-strong-password!"},
                follow_redirects=False,
            )
            assert r_missing.status_code == 403
            assert _l3_query_all(
                db_path,
                "SELECT bucket_key FROM rate_limit_buckets WHERE bucket_key LIKE 'login_ip:%'",
            ) == []

    def test_login_rate_limit_11th_429_and_success_resets_bucket(self, tmp_path: Path) -> None:
        db_path = tmp_path / "rl_login" / "asof.db"
        pw = "ratelimit-strong-password!"
        app = main.create_app(_l3_settings(db_path))
        with TestClient(app) as client:
            _l3_seed_user(db_path, username="rl_user", password=pw)

            for attempt in range(1, 11):
                resp = _l3_login(client, "rl_user", f"wrong-{attempt}")
                assert resp.status_code == 401, f"Expected 401 on attempt {attempt}"

            r_11 = _l3_login(client, "rl_user", "wrong-11")
            assert r_11.status_code == 429
            retry_after = r_11.headers.get("retry-after")
            assert retry_after is not None and int(retry_after) >= 1

        # Fresh instance: successful login resets login_ip:<ip> bucket
        db_path2 = tmp_path / "rl_reset" / "asof.db"
        app2 = main.create_app(_l3_settings(db_path2))
        with TestClient(app2) as client2:
            _l3_seed_user(db_path2, username="rl_user2", password=pw)
            for _ in range(5):
                assert _l3_login(client2, "rl_user2", "wrong-pw").status_code == 401

            bucket_before = _l3_query_one(
                db_path2,
                "SELECT attempt_count FROM rate_limit_buckets WHERE bucket_key LIKE 'login_ip:%'",
            )
            assert bucket_before is not None and int(bucket_before["attempt_count"]) == 5

            ok_resp = _l3_login(client2, "rl_user2", pw)
            assert ok_resp.status_code == 303
            assert ok_resp.headers["location"] == "/"

            assert (
                _l3_query_one(
                    db_path2,
                    "SELECT bucket_key FROM rate_limit_buckets WHERE bucket_key LIKE 'login_ip:%'",
                )
                is None
            )


# ---------------------------------------------------------------------------
# TC-4: Step 2 TOTP Replay Lock, Recovery Single-Use, CR-002 & CSP/CSS
# ---------------------------------------------------------------------------


class TestTC4MfaReplayRecoveryCr002AndCsp:
    def test_mfa_5_failures_revokes_session_and_cleans_bucket(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(security.time, "time", lambda: float(_FIXED_TIME))
        db_path = tmp_path / "mfa_lock" / "asof.db"
        pw = "mfa-lock-strong-password!"
        totp_secret = security.generate_totp_secret()
        wrong_code = _l3_wrong_totp_code(totp_secret, _FIXED_TIME)

        app = main.create_app(_l3_settings(db_path))
        with TestClient(app) as client:
            _l3_seed_user(
                db_path,
                username="mfa_user",
                password=pw,
                mfa_enabled=1,
                totp_secret=totp_secret,
            )
            r_s1 = _l3_login(client, "mfa_user", pw)
            assert r_s1.status_code == 303
            assert r_s1.headers["location"] == "/login/mfa"
            pending_cookies = _l3_cookie_headers(r_s1, security.SESSION_COOKIE_NAME)
            assert pending_cookies and "max-age=300" in pending_cookies[0].lower()

            pending_raw = client.cookies.get(security.SESSION_COOKIE_NAME)
            assert pending_raw is not None
            pending_id = security.hash_session_token(pending_raw)
            sess_row = _l3_query_one(db_path, "SELECT auth_stage FROM sessions WHERE id = ?", (pending_id,))
            assert sess_row is not None and sess_row["auth_stage"] == "pending_mfa"

            csrf = _l3_csrf(client.get("/login/mfa").text)
            for attempt in range(1, 5):
                resp = client.post(
                    "/login/mfa",
                    data={"code": wrong_code, "csrf_token": csrf},
                    follow_redirects=False,
                )
                assert resp.status_code == 401, f"Expected 401 on MFA attempt {attempt}"

            bucket_row = _l3_query_one(
                db_path,
                "SELECT attempt_count FROM rate_limit_buckets WHERE bucket_key = ?",
                (f"mfa_session:{pending_id}",),
            )
            assert bucket_row is not None and int(bucket_row["attempt_count"]) == 4

            r_5th = client.post(
                "/login/mfa",
                data={"code": wrong_code, "csrf_token": csrf},
                follow_redirects=False,
            )
            assert r_5th.status_code == 429
            assert r_5th.headers.get("retry-after") is not None
            assert _l3_query_one(db_path, "SELECT id FROM sessions WHERE id = ?", (pending_id,)) is None
            assert (
                _l3_query_one(
                    db_path,
                    "SELECT bucket_key FROM rate_limit_buckets WHERE bucket_key = ?",
                    (f"mfa_session:{pending_id}",),
                )
                is None
            )

    def test_mfa_step2_shared_ip_bucket_across_totp_and_recovery(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(security.time, "time", lambda: float(_FIXED_TIME))
        db_path = tmp_path / "mfa_shared_ip" / "asof.db"
        pw = "mfa-ip-strong-password!"
        totp_secret = security.generate_totp_secret()
        wrong_code = _l3_wrong_totp_code(totp_secret, _FIXED_TIME)
        codes = security.generate_recovery_codes()
        bad_recovery = "0000-0000-0000-0000"
        assert bad_recovery not in codes

        app = main.create_app(_l3_settings(db_path))
        with TestClient(app) as client:
            _l3_seed_user(
                db_path,
                username="mfa_ip_user",
                password=pw,
                mfa_enabled=1,
                totp_secret=totp_secret,
                recovery_codes=codes,
            )

            # Session 1: 4 wrong TOTP codes (total IP = 4)
            assert _l3_login(client, "mfa_ip_user", pw).status_code == 303
            csrf1 = _l3_csrf(client.get("/login/mfa").text)
            for _ in range(4):
                assert (
                    client.post(
                        "/login/mfa",
                        data={"code": wrong_code, "csrf_token": csrf1},
                        follow_redirects=False,
                    ).status_code
                    == 401
                )

            # Session 2: 4 wrong recovery codes (total IP = 8)
            client.cookies.clear()
            assert _l3_login(client, "mfa_ip_user", pw).status_code == 303
            csrf2 = _l3_csrf(client.get("/login/recovery").text)
            for _ in range(4):
                assert (
                    client.post(
                        "/login/recovery",
                        data={"recovery_code": bad_recovery, "csrf_token": csrf2},
                        follow_redirects=False,
                    ).status_code
                    == 401
                )

            # Session 3: 2 wrong TOTP codes (total IP = 10)
            client.cookies.clear()
            assert _l3_login(client, "mfa_ip_user", pw).status_code == 303
            csrf3 = _l3_csrf(client.get("/login/mfa").text)
            for _ in range(2):
                assert (
                    client.post(
                        "/login/mfa",
                        data={"code": wrong_code, "csrf_token": csrf3},
                        follow_redirects=False,
                    ).status_code
                    == 401
                )

            # 11th failure on /login/mfa -> 429 with Retry-After
            r_11_mfa = client.post(
                "/login/mfa",
                data={"code": wrong_code, "csrf_token": csrf3},
                follow_redirects=False,
            )
            assert r_11_mfa.status_code == 429
            assert r_11_mfa.headers.get("retry-after") is not None

            # Also blocked on /login/recovery sharing the same mfa_step2_ip bucket
            r_12_rec = client.post(
                "/login/recovery",
                data={"recovery_code": bad_recovery, "csrf_token": csrf3},
                follow_redirects=False,
            )
            assert r_12_rec.status_code == 429
            assert r_12_rec.headers.get("retry-after") is not None

    def test_mfa_valid_totp_rotates_and_blocks_replay(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(security.time, "time", lambda: float(_FIXED_TIME))
        db_path = tmp_path / "mfa_replay" / "asof.db"
        pw = "mfa-replay-strong-password!"
        totp_secret = security.generate_totp_secret()
        code_now = _totp_at(totp_secret, _FIXED_TIME)
        expected_step = _FIXED_TIME // _STEP_SECONDS

        app = main.create_app(_l3_settings(db_path))
        with TestClient(app) as client:
            _l3_seed_user(
                db_path,
                username="replay_user",
                password=pw,
                mfa_enabled=1,
                totp_secret=totp_secret,
            )
            assert _l3_login(client, "replay_user", pw).status_code == 303
            pending_raw = client.cookies.get(security.SESSION_COOKIE_NAME)
            assert pending_raw is not None
            pending_id = security.hash_session_token(pending_raw)
            csrf = _l3_csrf(client.get("/login/mfa").text)

            r_ok = client.post(
                "/login/mfa",
                data={"code": code_now, "csrf_token": csrf},
                follow_redirects=False,
            )
            assert r_ok.status_code == 303
            assert r_ok.headers["location"] == "/"

            auth_raw = client.cookies.get(security.SESSION_COOKIE_NAME)
            assert auth_raw is not None and auth_raw != pending_raw
            auth_id = security.hash_session_token(auth_raw)
            assert _l3_query_one(db_path, "SELECT id FROM sessions WHERE id = ?", (pending_id,)) is None
            auth_row = _l3_query_one(db_path, "SELECT auth_stage FROM sessions WHERE id = ?", (auth_id,))
            assert auth_row is not None and auth_row["auth_stage"] == "authenticated"

            user_row = _l3_query_one(db_path, "SELECT last_used_totp_step FROM users WHERE username = 'replay_user'")
            assert user_row is not None and int(user_row["last_used_totp_step"]) == expected_step

            # Re-login and replay the exact same TOTP code -> 401
            client.cookies.clear()
            assert _l3_login(client, "replay_user", pw).status_code == 303
            csrf2 = _l3_csrf(client.get("/login/mfa").text)
            r_replay = client.post(
                "/login/mfa",
                data={"code": code_now, "csrf_token": csrf2},
                follow_redirects=False,
            )
            assert r_replay.status_code == 401
            pending2_id = security.hash_session_token(client.cookies.get(security.SESSION_COOKIE_NAME))
            row2 = _l3_query_one(db_path, "SELECT auth_stage FROM sessions WHERE id = ?", (pending2_id,))
            assert row2 is not None and row2["auth_stage"] == "pending_mfa"

    def test_recovery_code_single_use_and_rotation(self, tmp_path: Path) -> None:
        db_path = tmp_path / "mfa_recovery" / "asof.db"
        pw = "recovery-strong-password!"
        totp_secret = security.generate_totp_secret()
        codes = security.generate_recovery_codes()

        app = main.create_app(_l3_settings(db_path))
        with TestClient(app) as client:
            _l3_seed_user(
                db_path,
                username="rec_user",
                password=pw,
                mfa_enabled=1,
                totp_secret=totp_secret,
                recovery_codes=codes,
            )
            assert _l3_login(client, "rec_user", pw).status_code == 303
            pending_id = security.hash_session_token(client.cookies.get(security.SESSION_COOKIE_NAME))
            csrf = _l3_csrf(client.get("/login/recovery").text)

            r_ok = client.post(
                "/login/recovery",
                data={"recovery_code": codes[0], "csrf_token": csrf},
                follow_redirects=False,
            )
            assert r_ok.status_code == 303
            assert r_ok.headers["location"] == "/"

            new_id = security.hash_session_token(client.cookies.get(security.SESSION_COOKIE_NAME))
            assert new_id != pending_id
            assert _l3_query_one(db_path, "SELECT id FROM sessions WHERE id = ?", (pending_id,)) is None
            used_rows = _l3_query_all(db_path, "SELECT used_at FROM recovery_codes WHERE used_at IS NOT NULL")
            unused_rows = _l3_query_all(db_path, "SELECT used_at FROM recovery_codes WHERE used_at IS NULL")
            assert len(used_rows) == 1
            assert len(unused_rows) == 9

            # Second use of the exact same recovery code -> 401
            client.cookies.clear()
            assert _l3_login(client, "rec_user", pw).status_code == 303
            csrf2 = _l3_csrf(client.get("/login/recovery").text)
            r_reuse = client.post(
                "/login/recovery",
                data={"recovery_code": codes[0], "csrf_token": csrf2},
                follow_redirects=False,
            )
            assert r_reuse.status_code == 401

    @pytest.mark.parametrize(
        "mutation_sql",
        [
            "UPDATE users SET is_active = 0 WHERE id = ?",
            "UPDATE users SET mfa_enabled = 0 WHERE id = ?",
        ],
    )
    def test_cr002_recovery_concurrent_deactivation_and_mfa_disable(
        self, tmp_path: Path, mutation_sql: str
    ) -> None:
        db_path = tmp_path / "cr002" / "asof.db"
        pw = "cr002-strong-password!"
        totp_secret = security.generate_totp_secret()
        codes = security.generate_recovery_codes()

        app = main.create_app(_l3_settings(db_path))
        with TestClient(app) as client:
            user_id = _l3_seed_user(
                db_path,
                username="cr002_user",
                password=pw,
                mfa_enabled=1,
                totp_secret=totp_secret,
                recovery_codes=codes,
            )
            assert _l3_login(client, "cr002_user", pw).status_code == 303
            pending_id = security.hash_session_token(client.cookies.get(security.SESSION_COOKIE_NAME))
            csrf = _l3_csrf(client.get("/login/recovery").text)

            # Mutate user state right before write_tx runs inside POST /login/recovery
            orig_write_tx = app.state.db.write_tx
            injected = False
            from contextlib import asynccontextmanager

            @asynccontextmanager
            async def _mutating_write_tx():
                nonlocal injected
                async with orig_write_tx() as conn:
                    if not injected:
                        injected = True
                        conn.execute(mutation_sql, (user_id,))
                    yield conn

            app.state.db.write_tx = _mutating_write_tx

            resp = client.post(
                "/login/recovery",
                data={"recovery_code": codes[0], "csrf_token": csrf},
                follow_redirects=False,
            )
            assert injected is True
            assert resp.status_code == 303
            assert resp.headers["location"] == "/login"
            cleared_hdrs = _l3_cookie_headers(resp, security.SESSION_COOKIE_NAME)
            assert cleared_hdrs and ("max-age=0" in cleared_hdrs[0].lower() or '=""' in cleared_hdrs[0])

            # Recovery code NOT consumed, pending session revoked, NO authenticated session created
            assert len(_l3_query_all(db_path, "SELECT id FROM recovery_codes WHERE used_at IS NOT NULL")) == 0
            assert _l3_query_one(db_path, "SELECT id FROM sessions WHERE id = ?", (pending_id,)) is None
            assert len(_l3_query_all(db_path, "SELECT id FROM sessions WHERE auth_stage = 'authenticated'")) == 0

    def test_rendered_auth_pages_headers_csp_hash_and_css(self, tmp_path: Path) -> None:
        fresh_app = main.create_app(_l3_settings(tmp_path / "csp_fresh" / "asof.db"))
        pages: list[tuple[str, httpx.Response]] = []

        with TestClient(fresh_app) as c_fresh:
            pages.append(("/setup", c_fresh.get("/setup")))

        db_path = tmp_path / "csp_auth" / "asof.db"
        auth_app = main.create_app(_l3_settings(db_path))
        pw = "csp-strong-password!"
        with TestClient(auth_app) as c_auth:
            _l3_seed_user(
                db_path,
                username="csp_user",
                password=pw,
                mfa_enabled=1,
                totp_secret=security.generate_totp_secret(),
            )
            pages.append(("/login", c_auth.get("/login")))
            assert _l3_login(c_auth, "csp_user", pw).status_code == 303
            pages.append(("/login/mfa", c_auth.get("/login/mfa")))
            pages.append(("/login/recovery", c_auth.get("/login/recovery")))

        for route_path, resp in pages:
            assert resp.status_code == 200, route_path
            assert resp.headers["cache-control"] == "no-store", route_path
            assert resp.headers["pragma"] == "no-cache", route_path
            assert resp.headers["x-content-type-options"] == "nosniff", route_path
            assert resp.headers["x-frame-options"] == "DENY", route_path
            assert resp.headers["referrer-policy"] == "same-origin", route_path

            csp = resp.headers["content-security-policy"]
            assert "unsafe-inline" not in csp, route_path
            assert "unsafe-eval" not in csp, route_path
            csp_match = re.search(r"script-src\s+'self'\s+'sha256-([^']+)'", csp)
            assert csp_match is not None, f"Missing CSP script-src sha256 on {route_path}: {csp}"
            expected_csp_hash = csp_match.group(1)

            # Exact inline <script> body SHA-256 must match CSP header (G3-D4-I-01)
            scripts = re.findall(
                r"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>",
                resp.text,
                flags=re.DOTALL | re.IGNORECASE,
            )
            inline_bodies = [
                body for attrs, body in scripts if not re.search(r"\bsrc\s*=", attrs, flags=re.IGNORECASE)
            ]
            assert len(inline_bodies) == 1, f"Expected 1 inline script on {route_path}, got {len(inline_bodies)}"
            actual_hash = base64.b64encode(
                hashlib.sha256(inline_bodies[0].encode("utf-8")).digest()
            ).decode("ascii")
            assert actual_hash == expected_csp_hash, f"CSP hash mismatch on {route_path}"

            # Zero inline style= or on*= attributes (G2-D4-I-01)
            assert re.search(r"\bstyle\s*=", resp.text, flags=re.IGNORECASE) is None, route_path
            assert re.search(r"\bon[a-z]+\s*=", resp.text, flags=re.IGNORECASE) is None, route_path

            # Zero external CDN links and zero pink/rose tokens
            lowered = resp.text.lower()
            for banned in ("http://", "https://", "fonts.googleapis", "unpkg", "jsdelivr"):
                assert banned not in lowered, f"External ref {banned!r} on {route_path}"
            for pattern in _FORBIDDEN_PINK_ROSE_PATTERNS:
                assert re.search(pattern, lowered) is None, f"Pink/rose token {pattern!r} on {route_path}"
