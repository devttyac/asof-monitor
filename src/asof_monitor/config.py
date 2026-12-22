"""Application configuration loaded from environment variables."""

from __future__ import annotations

import ipaddress
import os
import secrets
import stat
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, cast

EnvMode = Literal["production", "development"]
CookieSecureMode = Literal["auto", "true", "false"]

_DEFAULT_DB_PATH = "/data/asof_monitor.db"
_MIN_SECRET_BYTES = 32
_VALID_ENV_MODES = frozenset({"production", "development"})
_VALID_COOKIE_MODES = frozenset({"auto", "true", "false"})
_TRUTHY_VALUES = frozenset({"true", "1", "yes", "on"})
_FALSY_VALUES = frozenset({"false", "0", "no", "off"})
_MACOS_SYSTEM_SYMLINKS = frozenset(
    {
        ("/var", "/private/var"),
        ("/tmp", "/private/tmp"),
        ("/etc", "/private/etc"),
    }
)
_SHARED_SYSTEM_DIRS = frozenset(
    {
        "/",
        "/tmp",
        "/private/tmp",
        "/var",
        "/private/var",
        "/var/tmp",
        "/private/var/tmp",
        "/var/folders",
        "/private/var/folders",
        "/etc",
        "/private/etc",
    }
)


def _norm_for_compare(path_str: str) -> str:
    norm = os.path.normpath(path_str)
    return norm.lower() if sys.platform == "darwin" else norm


def _is_within(candidate: str, root: str) -> bool:
    """Return True if ``candidate`` equals ``root`` or is strictly inside ``root``."""
    cand_norm = _norm_for_compare(candidate)
    root_norm = _norm_for_compare(root)
    try:
        return os.path.commonpath([cand_norm, root_norm]) == root_norm
    except ValueError:
        return False


def _is_macos_system_symlink(path_str: str) -> bool:
    if sys.platform != "darwin":
        return False
    norm = os.path.normpath(path_str)
    return (norm, os.path.realpath(norm)) in _MACOS_SYSTEM_SYMLINKS


def _is_shared_directory(path_str: str, st: os.stat_result) -> bool:
    if st.st_mode & stat.S_ISVTX:
        return True
    norm = _norm_for_compare(path_str)
    real = _norm_for_compare(os.path.realpath(path_str))
    if norm in _SHARED_SYSTEM_DIRS or real in _SHARED_SYSTEM_DIRS:
        return True
    tmpdir = os.environ.get("TMPDIR")
    if tmpdir:
        tmpdir_norm = _norm_for_compare(tmpdir)
        tmpdir_real = _norm_for_compare(os.path.realpath(tmpdir))
        if norm == tmpdir_norm or real == tmpdir_real:
            return True
    return False


def _check_not_in_static_dir(candidate: str) -> None:
    lexical_cand = os.path.normpath(os.path.abspath(candidate))
    real_cand = os.path.realpath(lexical_cand)

    if _is_within(lexical_cand, "/static") or _is_within(real_cand, "/static"):
        print(
            f"ERROR: Refusing development secret path under '/static/': '{candidate}'",
            file=sys.stderr,
        )
        raise SystemExit(1)

    pkg_dir = os.path.normpath(os.fspath(Path(__file__).resolve().parent))
    pkg_real = os.path.realpath(pkg_dir)
    for root, target in ((pkg_dir, lexical_cand), (pkg_real, real_cand)):
        if _is_within(target, root):
            rel = os.path.relpath(target, root)
            parts = Path(rel).parts
            if sys.platform == "darwin":
                has_static = any(part.lower() == "static" for part in parts)
            else:
                has_static = "static" in parts
            if has_static:
                print(
                    f"ERROR: Refusing development secret path inside package static subtree: "
                    f"'{candidate}'",
                    file=sys.stderr,
                )
                raise SystemExit(1)


def _ensure_dir_mode_0700(dir_path: str) -> None:
    """Ensure ``dir_path`` is a real directory and tighten to 0o700 if owned and non-shared."""
    target = dir_path
    if _is_macos_system_symlink(dir_path):
        target = os.path.realpath(dir_path)
        if _norm_for_compare(target) not in _SHARED_SYSTEM_DIRS:
            print(
                f"ERROR: Refusing non-shared macOS symlink target '{target}' for '{dir_path}'.",
                file=sys.stderr,
            )
            raise SystemExit(1)

    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        print(
            f"ERROR: Refusing development secret parent directory '{dir_path}': {exc}",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            print(
                f"ERROR: Development secret parent path '{dir_path}' is not a directory.",
                file=sys.stderr,
            )
            raise SystemExit(1)
        if st.st_uid == os.getuid() and not _is_shared_directory(target, st):
            if stat.S_IMODE(st.st_mode) != 0o700:
                os.fchmod(fd, 0o700)
    except OSError as exc:
        print(
            f"ERROR: Failed to validate or tighten directory '{dir_path}': {exc}",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc
    finally:
        os.close(fd)


def _validate_and_prepare_secret_dir(parent_dir: Path) -> None:
    """Validate ancestors against symlinks/static dirs and ensure parent dir exists."""
    abs_parent = os.path.normpath(os.path.abspath(os.fspath(parent_dir)))
    _check_not_in_static_dir(abs_parent)

    parts: list[str] = []
    current = abs_parent
    while True:
        parts.append(current)
        nxt = os.path.dirname(current)
        if nxt == current:
            break
        current = nxt
    parts.reverse()

    missing: list[str] = []
    seen_missing = False
    for segment in parts:
        if seen_missing:
            missing.append(segment)
            continue
        try:
            st = os.lstat(segment)
        except FileNotFoundError:
            seen_missing = True
            missing.append(segment)
            continue
        except OSError as exc:
            print(
                f"ERROR: Failed to inspect path segment '{segment}': {exc}",
                file=sys.stderr,
            )
            raise SystemExit(1) from exc
        if stat.S_ISLNK(st.st_mode):
            if _is_macos_system_symlink(segment):
                continue
            print(
                f"ERROR: Refusing symlink in development secret path: '{segment}'",
                file=sys.stderr,
            )
            raise SystemExit(1)
        if not stat.S_ISDIR(st.st_mode):
            print(
                f"ERROR: Development secret parent path segment is not a directory: '{segment}'",
                file=sys.stderr,
            )
            raise SystemExit(1)

    if missing:
        for seg in missing:
            try:
                os.mkdir(seg, 0o700)
            except FileExistsError:
                pass
            except OSError as exc:
                print(
                    f"ERROR: Failed to create development secret directory '{seg}': {exc}",
                    file=sys.stderr,
                )
                raise SystemExit(1) from exc
            try:
                st = os.lstat(seg)
            except OSError as exc:
                print(
                    f"ERROR: Failed to inspect created directory '{seg}': {exc}",
                    file=sys.stderr,
                )
                raise SystemExit(1) from exc
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                print(
                    f"ERROR: Refusing non-directory or symlinked path created at '{seg}'",
                    file=sys.stderr,
                )
                raise SystemExit(1)
            _ensure_dir_mode_0700(seg)
    else:
        _ensure_dir_mode_0700(abs_parent)

    _check_not_in_static_dir(abs_parent)


@dataclass(frozen=True, slots=True)
class Settings:
    """Immutable runtime settings for ASOF Monitor."""

    db_path: Path
    secret_key: str = field(repr=False)
    env: EnvMode = "production"
    cookie_secure: CookieSecureMode = "auto"
    trusted_proxy_ips: tuple[str, ...] = ()
    allow_private_webhooks: bool = False
    key_rotation_warn_days: int = 90
    run_retention_days: int = 30
    audit_retention_days: int = 90


def _parse_bool(raw: str | None, *, default: bool, name: str) -> bool:
    if raw is None or not raw.strip():
        return default
    normalized = raw.strip().lower()
    if normalized in _TRUTHY_VALUES:
        return True
    if normalized in _FALSY_VALUES:
        return False
    raise ValueError(f"Invalid boolean for {name}: {raw!r}")


def _parse_positive_int(raw: str | None, *, default: int, name: str) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid integer for {name}: {raw!r}") from exc
    if value < 1:
        raise ValueError(f"{name} must be >= 1, got {value}")
    return value


def _parse_trusted_proxy_ips(raw: str | None) -> tuple[str, ...]:
    if raw is None or not raw.strip():
        return ()
    entries: list[str] = []
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        try:
            if "/" in token:
                entries.append(str(ipaddress.ip_network(token, strict=False)))
            else:
                entries.append(str(ipaddress.ip_address(token)))
        except ValueError as exc:
            raise ValueError(
                f"Invalid IP or CIDR in ASOF_TRUSTED_PROXY_IPS: {token!r}"
            ) from exc
    return tuple(entries)


def _read_existing_dev_secret(key_path: Path) -> str:
    try:
        st = os.lstat(key_path)
    except FileNotFoundError as exc:
        print(
            f"ERROR: Development secret key file '{key_path}' disappeared during read.",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc
    except OSError as exc:
        print(
            f"ERROR: Failed to inspect secret key file '{key_path}': {exc}",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        print(
            f"ERROR: Refusing to read secret key path '{key_path}': not a regular file.",
            file=sys.stderr,
        )
        raise SystemExit(1)

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(key_path, flags)
    except OSError as exc:
        print(
            f"ERROR: Failed to safely open secret key file '{key_path}': {exc}",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            print(
                f"ERROR: Refusing to read secret key path '{key_path}': not a regular file.",
                file=sys.stderr,
            )
            raise SystemExit(1)
        if fst.st_uid == os.getuid() and stat.S_IMODE(fst.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            existing = fh.read().strip()
    except (OSError, UnicodeDecodeError) as exc:
        print(
            f"ERROR: Failed to read development secret key file '{key_path}': "
            f"{type(exc).__name__}.",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc
    finally:
        if fd != -1:
            os.close(fd)

    if not existing or len(existing.encode("utf-8")) < _MIN_SECRET_BYTES:
        print(
            f"ERROR: Existing development secret key file '{key_path}' is empty or shorter "
            f"than {_MIN_SECRET_BYTES} bytes.",
            file=sys.stderr,
        )
        raise SystemExit(1)

    return existing


def _load_or_create_dev_secret(key_path: Path) -> str:
    _validate_and_prepare_secret_dir(key_path.parent)
    _check_not_in_static_dir(os.fspath(key_path))

    try:
        os.lstat(key_path)
    except FileNotFoundError:
        pass
    else:
        return _read_existing_dev_secret(key_path)

    new_secret = secrets.token_urlsafe(32)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(key_path, flags, 0o600)
    except FileExistsError:
        return _read_existing_dev_secret(key_path)
    except OSError as exc:
        print(
            f"ERROR: Failed to create secret key file '{key_path}': {exc}",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc

    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(new_secret + "\n")
    finally:
        if fd != -1:
            os.close(fd)

    return new_secret


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    """Load and validate application settings from ``env`` (defaults to ``os.environ``)."""
    source: Mapping[str, str] = os.environ if env is None else env

    raw_db_path = source.get("ASOF_DB_PATH", "").strip()
    db_path = Path(raw_db_path) if raw_db_path else Path(_DEFAULT_DB_PATH)

    raw_env = source.get("ASOF_ENV", "production").strip().lower()
    if raw_env not in _VALID_ENV_MODES:
        raise ValueError(
            f"Invalid ASOF_ENV: {raw_env!r}. Expected one of: production, development."
        )
    env_mode = cast(EnvMode, raw_env)

    raw_cookie_secure = source.get("ASOF_COOKIE_SECURE", "auto").strip().lower()
    if raw_cookie_secure not in _VALID_COOKIE_MODES:
        raise ValueError(
            f"Invalid ASOF_COOKIE_SECURE: {raw_cookie_secure!r}. "
            "Expected one of: auto, true, false."
        )
    cookie_secure = cast(CookieSecureMode, raw_cookie_secure)

    secret_key = source.get("ASOF_SECRET_KEY", "").strip()
    if env_mode == "production":
        if not secret_key or len(secret_key.encode("utf-8")) < _MIN_SECRET_BYTES:
            print(
                f"ERROR: ASOF_SECRET_KEY must be set to at least {_MIN_SECRET_BYTES} UTF-8 bytes "
                "when ASOF_ENV=production.",
                file=sys.stderr,
            )
            raise SystemExit(1)
    elif not secret_key:
        secret_key = _load_or_create_dev_secret(db_path.parent / ".secret_key")

    trusted_proxy_ips = _parse_trusted_proxy_ips(source.get("ASOF_TRUSTED_PROXY_IPS"))
    allow_private_webhooks = _parse_bool(
        source.get("ASOF_ALLOW_PRIVATE_WEBHOOKS"),
        default=False,
        name="ASOF_ALLOW_PRIVATE_WEBHOOKS",
    )
    key_rotation_warn_days = _parse_positive_int(
        source.get("ASOF_KEY_ROTATION_WARN_DAYS"),
        default=90,
        name="ASOF_KEY_ROTATION_WARN_DAYS",
    )
    run_retention_days = _parse_positive_int(
        source.get("ASOF_RUN_RETENTION_DAYS"),
        default=30,
        name="ASOF_RUN_RETENTION_DAYS",
    )
    audit_retention_days = _parse_positive_int(
        source.get("ASOF_AUDIT_RETENTION_DAYS"),
        default=90,
        name="ASOF_AUDIT_RETENTION_DAYS",
    )

    return Settings(
        db_path=db_path,
        secret_key=secret_key,
        env=env_mode,
        cookie_secure=cookie_secure,
        trusted_proxy_ips=trusted_proxy_ips,
        allow_private_webhooks=allow_private_webhooks,
        key_rotation_warn_days=key_rotation_warn_days,
        run_retention_days=run_retention_days,
        audit_retention_days=audit_retention_days,
    )
