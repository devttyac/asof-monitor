"""Standalone Python 3.9+ stdlib-only CLI for ASOF Monitor hosts."""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import plistlib
import re
import shlex
import ssl
import stat
import subprocess
import sys
from typing import Any, Callable, Dict, List, NoReturn, Optional, Sequence, Tuple
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from xml.parsers import expat

from . import __version__

EXIT_OK = 0
EXIT_HTTP_OR_NETWORK = 1
EXIT_VALIDATION = 2

MAX_PAYLOAD_BYTES = 65536
MAX_RESPONSE_BYTES = 1048576
MAX_ERROR_BODY_PREVIEW = 512
MAX_CREDENTIALS_FILE_BYTES = 4096
MAX_CANDIDATES_FILE_BYTES = 262144
MAX_PLIST_BYTES = 65536
MAX_DISCOVER_CANDIDATES = 200
DEFAULT_LAUNCHD_DIR = Path("/Library/LaunchDaemons")

MAX_MACHINE_ID_LEN = 128
MAX_HOSTNAME_LEN = 128
MAX_AGENT_VERSION_LEN = 64
MAX_JOB_KEY_LEN = 256
MAX_DISPLAY_NAME_LEN = 128
MAX_SCHEDULE_EXPR_LEN = 128
MAX_SOURCE_LEN = 64
MAX_SUMMARY_LEN = 512

DEFAULT_TIMEOUT_SECONDS = 15.0
MAX_TIMEOUT_SECONDS = 300.0
KEY_PREFIX = "asof_hk_"

VALID_RUN_STATUSES = ("succeeded", "failed", "missed")
VALID_DISCOVER_SOURCES = ("crontab", "systemd-user", "launchd-daemons")
_CALENDAR_FIELDS: Tuple[Tuple[str, int, int], ...] = (
    ("Minute", 0, 59),
    ("Hour", 0, 23),
    ("Day", 1, 31),
    ("Month", 1, 12),
    ("Weekday", 0, 7),
)
ALLOWED_CANDIDATE_KEYS = frozenset(
    ("job_key", "display_name", "schedule_expr", "source")
)
FORBIDDEN_SECRET_FLAGS = frozenset(
    (
        "--api-key",
        "--api_key",
        "--apikey",
        "--token",
        "--bearer",
        "--secret",
        "--key",
    )
)
SPECIAL_CRON_SCHEDULES = frozenset(
    (
        "@reboot",
        "@yearly",
        "@annually",
        "@monthly",
        "@weekly",
        "@daily",
        "@midnight",
        "@hourly",
    )
)
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SANITIZE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_TOKEN_REDACT_RE = re.compile(r"asof_hk_[A-Za-z0-9_-]+")
_WHITESPACE_OR_CTRL_RE = re.compile(r"[\s\x00-\x1f\x7f]")


class ValidationError(Exception):
    """Raised for CLI, secret-custody, transport, or payload validation errors."""


class TransportError(Exception):
    """Raised for HTTP or network transport failures."""


class _SafeArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises ValidationError instead of calling sys.exit."""

    def error(self, message: str) -> NoReturn:
        sanitized = _TOKEN_REDACT_RE.sub("[REDACTED]", message)
        raise ValidationError(sanitized)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all HTTP redirects so Bearer credentials can never leak across hops."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect ({code}) refused to prevent credential leakage",
            headers,
            fp,
        )


def _reject_forbidden_secret_flags(argv: Sequence[str]) -> None:
    """Reject secret-bearing CLI flags before argparse can echo their values."""
    for arg in argv:
        if arg == "--":
            break
        flag = arg.split("=", 1)[0].lower()
        if flag in FORBIDDEN_SECRET_FLAGS:
            raise ValidationError(
                "API keys must not be passed as CLI flags; "
                "set ASOF_API_KEY or use --credentials-file."
            )


def _redact_secret(text: str, api_key: Optional[str] = None) -> str:
    """Mask any raw API key material before writing output or errors."""
    redacted = text
    if api_key:
        redacted = redacted.replace(api_key, "[REDACTED]")
    return _TOKEN_REDACT_RE.sub("[REDACTED]", redacted)


def _is_loopback_host(hostname: str) -> bool:
    """Return True only for localhost and IP loopback literals."""
    normalized = hostname.strip().lower()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def validate_base_url(raw_url: Optional[str], *, allow_insecure_http: bool) -> str:
    """Validate and normalize the monitor base URL under transport rules."""
    if not raw_url or not raw_url.strip():
        raise ValidationError("Missing monitor URL: pass --url or set ASOF_URL.")

    cleaned = raw_url.strip()
    if _WHITESPACE_OR_CTRL_RE.search(cleaned):
        raise ValidationError("Monitor URL must not contain whitespace or control characters.")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValidationError(
            f"Unsupported URL scheme {scheme or '<empty>'!r}; only https:// and http:// are allowed."
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValidationError("Monitor URL must not contain embedded userinfo credentials.")
    if parsed.query or parsed.fragment:
        raise ValidationError("Monitor URL must not include a query string or fragment.")

    hostname = parsed.hostname
    if not hostname:
        raise ValidationError("Monitor URL must include a hostname.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValidationError("Monitor URL contains an invalid port number.") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValidationError("Monitor URL port must be between 1 and 65535.")

    if scheme == "http" and not _is_loopback_host(hostname):
        sys.stderr.write(
            "warning: insecure http:// transport requested for non-loopback host "
            f"{hostname!r}\n"
        )
        if not allow_insecure_http:
            raise ValidationError(
                "Refusing insecure http:// request to non-loopback host. "
                "Use https:// or pass --allow-insecure-http explicitly."
            )

    netloc = parsed.netloc
    path = parsed.path.rstrip("/")
    return urllib.parse.urlunsplit((scheme, netloc, path, "", ""))


def validate_timeout(timeout: float) -> float:
    """Validate the HTTP timeout in seconds."""
    if not math.isfinite(timeout) or timeout <= 0.0 or timeout > MAX_TIMEOUT_SECONDS:
        raise ValidationError(
            f"--timeout must be a finite number greater than 0 and at most {MAX_TIMEOUT_SECONDS}."
        )
    return timeout


def validate_api_key(raw_key: str) -> str:
    """Validate key syntax without exposing the key value."""
    key = raw_key.strip()
    if not key:
        raise ValidationError(
            "Missing API key: set ASOF_API_KEY or pass --credentials-file."
        )
    if _WHITESPACE_OR_CTRL_RE.search(key):
        raise ValidationError(
            "API key must be a single line with no whitespace or control characters."
        )
    if not key.startswith(KEY_PREFIX):
        raise ValidationError(
            f"Invalid API key format: expected key starting with '{KEY_PREFIX}'."
        )
    return key


def load_api_key(credentials_file: Optional[str]) -> str:
    """Load the scoped host API key from --credentials-file or ASOF_API_KEY."""
    if credentials_file is not None:
        return _read_credentials_file(credentials_file)
    return validate_api_key(os.environ.get("ASOF_API_KEY", ""))


def _read_credentials_file(path_str: str) -> str:
    """Safely read a credentials file rejecting symlinks and loose permissions."""
    if not path_str:
        raise ValidationError("--credentials-file path must not be empty.")

    try:
        link_stat = os.lstat(path_str)
    except OSError as exc:
        raise ValidationError(f"Cannot inspect credentials file: {exc.strerror or exc}.") from exc

    if stat.S_ISLNK(link_stat.st_mode):
        raise ValidationError("Credentials file must not be a symlink.")
    if not stat.S_ISREG(link_stat.st_mode):
        raise ValidationError("Credentials file must be a regular file.")
    if (link_stat.st_mode & 0o077) != 0:
        raise ValidationError(
            "Credentials file permissions are too permissive; require mode 0600 or stricter."
        )

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path_str, open_flags)
    except OSError as exc:
        raise ValidationError(f"Cannot open credentials file: {exc.strerror or exc}.") from exc

    try:
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode):
            raise ValidationError("Credentials file must be a regular file.")
        if file_stat.st_ino != link_stat.st_ino or file_stat.st_dev != link_stat.st_dev:
            raise ValidationError("Credentials file changed during open; refusing to read.")
        if (file_stat.st_mode & 0o077) != 0:
            raise ValidationError(
                "Credentials file permissions are too permissive; require mode 0600 or stricter."
            )
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, MAX_CREDENTIALS_FILE_BYTES + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_CREDENTIALS_FILE_BYTES:
                raise ValidationError(
                    f"Credentials file exceeds {MAX_CREDENTIALS_FILE_BYTES} bytes."
                )
        raw_bytes = b"".join(chunks)
    except OSError as exc:
        raise ValidationError(f"Cannot read credentials file: {exc.strerror or exc}.") from exc
    finally:
        os.close(fd)

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError("Credentials file must contain valid UTF-8 text.") from exc

    return validate_api_key(raw_text)


def _validate_str_field(
    value: Any,
    field_name: str,
    *,
    min_len: int = 0,
    max_len: int,
) -> str:
    """Validate that a field is a string within inclusive length bounds."""
    if not isinstance(value, str):
        raise ValidationError(f"{field_name} must be a string.")
    if len(value) < min_len:
        raise ValidationError(f"{field_name} must be at least {min_len} character(s).")
    if len(value) > max_len:
        raise ValidationError(f"{field_name} must be at most {max_len} characters.")
    return value


def _validate_iso_timestamp(value: str, field_name: str) -> str:
    """Validate a timezone-aware ISO-8601 timestamp (Python 3.9 compatible)."""
    if not value or _WHITESPACE_OR_CTRL_RE.search(value):
        raise ValidationError(f"{field_name} must be a timezone-aware ISO-8601 timestamp.")
    candidate = value[:-1] + "+00:00" if value[-1] in ("Z", "z") else value
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise ValidationError(
            f"{field_name} is not a valid ISO-8601 timestamp."
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValidationError(
            f"{field_name} must include a timezone offset (e.g. 'Z' or '+00:00')."
        )
    return value


def _serialize_payload(payload: Dict[str, Any]) -> bytes:
    """Compactly serialize a JSON payload and enforce the 65,536-byte cap."""
    try:
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"Cannot encode request payload as JSON: {exc}.") from exc
    if len(body) > MAX_PAYLOAD_BYTES:
        raise ValidationError(
            f"Request payload is {len(body)} bytes, exceeding the {MAX_PAYLOAD_BYTES}-byte limit."
        )
    return body


def _build_opener() -> urllib.request.OpenerDirector:
    """Build a urllib opener with redirect blocking and default TLS verification."""
    ssl_ctx = ssl.create_default_context()
    return urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ssl_ctx),
    )


def _read_bounded_stream(stream: Any, max_bytes: int) -> bytes:
    """Read at most max_bytes from an HTTP response stream."""
    data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise TransportError(f"Server response exceeded {max_bytes} bytes.")
    return data


def _http_request_json(
    *,
    base_url: str,
    path: str,
    method: str,
    timeout: float,
    payload: Optional[Dict[str, Any]] = None,
    api_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Send an HTTP request without redirects and return the decoded JSON object."""
    full_url = f"{base_url}{path}"
    parsed = urllib.parse.urlsplit(full_url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValidationError("Refusing non-HTTP(S) request URL.")

    headers: Dict[str, str] = {"Accept": "application/json"}
    data: Optional[bytes] = None
    if payload is not None:
        data = _serialize_payload(payload)
        headers["Content-Type"] = "application/json"
    if api_key is not None:
        headers["Authorization"] = f"Bearer {api_key}"

    request = urllib.request.Request(full_url, data=data, headers=headers, method=method)
    opener = _build_opener()

    try:
        with opener.open(request, timeout=timeout) as response:
            raw_body = _read_bounded_stream(response, MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as exc:
        preview = ""
        try:
            err_bytes = exc.read(MAX_ERROR_BODY_PREVIEW)
            if err_bytes:
                preview = err_bytes.decode("utf-8", errors="replace").strip()
        except Exception:
            preview = ""
        finally:
            try:
                exc.close()
            except Exception:
                pass
        reason = _redact_secret(str(exc.reason), api_key)
        detail = f"HTTP {exc.code} {reason}".strip()
        if preview:
            detail = f"{detail}: {_redact_secret(preview, api_key)}"
        raise TransportError(detail) from exc
    except urllib.error.URLError as exc:
        reason = _redact_secret(str(exc.reason), api_key)
        raise TransportError(f"Network error contacting monitor: {reason}") from exc
    except OSError as exc:
        reason = _redact_secret(str(exc), api_key)
        raise TransportError(f"I/O error contacting monitor: {reason}") from exc

    if not raw_body:
        return {}
    try:
        decoded = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TransportError("Monitor returned invalid JSON response.") from exc
    if not isinstance(decoded, dict):
        raise TransportError("Monitor returned unexpected non-object JSON response.")
    return decoded


def _validate_candidate(item: Any, index: int) -> Dict[str, str]:
    """Validate a single discovery candidate object against the ingest contract."""
    if not isinstance(item, dict):
        raise ValidationError(f"Candidate at index {index} must be a JSON object.")
    extra = sorted(set(item.keys()) - ALLOWED_CANDIDATE_KEYS)
    if extra:
        raise ValidationError(
            f"Candidate at index {index} has unexpected field(s): {', '.join(extra)}."
        )
    if "job_key" not in item:
        raise ValidationError(f"Candidate at index {index} is missing required 'job_key'.")

    candidate: Dict[str, str] = {
        "job_key": _validate_str_field(
            item["job_key"],
            f"candidates[{index}].job_key",
            min_len=1,
            max_len=MAX_JOB_KEY_LEN,
        )
    }
    if item.get("display_name") is not None:
        candidate["display_name"] = _validate_str_field(
            item["display_name"],
            f"candidates[{index}].display_name",
            max_len=MAX_DISPLAY_NAME_LEN,
        )
    if item.get("schedule_expr") is not None:
        candidate["schedule_expr"] = _validate_str_field(
            item["schedule_expr"],
            f"candidates[{index}].schedule_expr",
            max_len=MAX_SCHEDULE_EXPR_LEN,
        )
    if item.get("source") is not None:
        candidate["source"] = _validate_str_field(
            item["source"],
            f"candidates[{index}].source",
            max_len=MAX_SOURCE_LEN,
        )
    return candidate


def _load_candidates_from_file(path_str: str) -> List[Dict[str, str]]:
    """Load discovery candidates from a JSON file."""
    try:
        with open(path_str, "rb") as handle:
            raw = handle.read(MAX_CANDIDATES_FILE_BYTES + 1)
    except OSError as exc:
        raise ValidationError(f"Cannot read candidates file: {exc.strerror or exc}.") from exc
    if len(raw) > MAX_CANDIDATES_FILE_BYTES:
        raise ValidationError(
            f"Candidates file exceeds {MAX_CANDIDATES_FILE_BYTES} bytes."
        )
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError("Candidates file must contain valid UTF-8 JSON.") from exc

    if isinstance(parsed, dict):
        items = parsed.get("candidates")
    elif isinstance(parsed, list):
        items = parsed
    else:
        raise ValidationError(
            "Candidates JSON must be a list or an object with a 'candidates' list."
        )

    if not isinstance(items, list):
        raise ValidationError("Candidates JSON must provide a list of candidate objects.")
    return [_validate_candidate(entry, idx) for idx, entry in enumerate(items)]


def _load_candidates_from_args(raw_items: Sequence[str]) -> List[Dict[str, str]]:
    """Load discovery candidates from repeatable --candidate JSON arguments."""
    results: List[Dict[str, str]] = []
    for idx, raw_item in enumerate(raw_items):
        try:
            parsed = json.loads(raw_item)
        except json.JSONDecodeError as exc:
            raise ValidationError(
                f"Invalid JSON in --candidate #{idx + 1}: {exc.msg}."
            ) from exc
        results.append(_validate_candidate(parsed, idx))
    return results


def _extract_command_name(command: str) -> str:
    """Derive a sanitized basename from a cron command without keeping secrets."""
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()

    executable = ""
    for token in tokens:
        if _ENV_ASSIGN_RE.match(token):
            continue
        executable = token
        break
    basename = os.path.basename(executable) if executable else "job"
    sanitized = _SANITIZE_NAME_RE.sub("-", basename).strip(".-")
    return (sanitized or "job")[:64]


def _parse_crontab_lines(text: str) -> List[Dict[str, str]]:
    """Parse crontab text into sanitized, deterministic discovery candidates."""
    candidates: List[Dict[str, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or _ENV_ASSIGN_RE.match(line):
            continue

        schedule_expr = ""
        command = ""
        if line.startswith("@"):
            parts = line.split(None, 1)
            if len(parts) != 2 or parts[0].lower() not in SPECIAL_CRON_SCHEDULES:
                continue
            schedule_expr, command = parts[0], parts[1].strip()
        else:
            parts = line.split(None, 5)
            if len(parts) != 6:
                continue
            schedule_expr = " ".join(parts[:5])
            command = parts[5].strip()

        if not command:
            continue
        name = _extract_command_name(command)
        digest = hashlib.sha256(f"{schedule_expr}\0{command}".encode("utf-8")).hexdigest()[:8]
        job_key = f"cron-{name}-{digest}"[:MAX_JOB_KEY_LEN]
        candidates.append(
            {
                "job_key": job_key,
                "display_name": name[:MAX_DISPLAY_NAME_LEN],
                "schedule_expr": schedule_expr[:MAX_SCHEDULE_EXPR_LEN],
                "source": "crontab",
            }
        )
    return candidates


def _parse_systemd_user_timers(text: str) -> List[Dict[str, str]]:
    """Parse `systemctl --user list-timers --plain --no-legend` output."""
    candidates: List[Dict[str, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        unit_name = ""
        for token in line.split():
            if token.endswith(".timer"):
                unit_name = token
                break
        if not unit_name:
            continue
        sanitized = _SANITIZE_NAME_RE.sub("-", unit_name).strip(".-")
        if not sanitized:
            continue
        job_key = f"systemd-user-{sanitized}"[:MAX_JOB_KEY_LEN]
        candidates.append(
            {
                "job_key": job_key,
                "display_name": sanitized[:MAX_DISPLAY_NAME_LEN],
                "source": "systemd-user",
            }
        )
    return candidates


def _is_strict_int(value: Any) -> bool:
    """Return True if value is an int and not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def _calendar_entry_to_fields(entry: Any) -> Optional[Tuple[str, str, str, str, str]]:
    """Convert one launchd StartCalendarInterval dict into 5 cron field strings."""
    if not isinstance(entry, dict):
        return None
    fields: List[str] = []
    for key, low, high in _CALENDAR_FIELDS:
        if key not in entry:
            fields.append("*")
            continue
        raw = entry[key]
        if not _is_strict_int(raw) or not (low <= raw <= high):
            return None
        fields.append(str(raw))
    return (fields[0], fields[1], fields[2], fields[3], fields[4])


def _calendar_interval_to_cron(interval: Any) -> Optional[str]:
    """Convert a launchd StartCalendarInterval dict or list of dicts to cron text."""
    if isinstance(interval, dict):
        fields = _calendar_entry_to_fields(interval)
        return " ".join(fields) if fields is not None else None
    if isinstance(interval, list):
        if not interval:
            return None
        entries: List[Tuple[str, str, str, str, str]] = []
        seen = set()
        for item in interval:
            fields = _calendar_entry_to_fields(item)
            if fields is None:
                return None
            if fields not in seen:
                seen.add(fields)
                entries.append(fields)
        if len(entries) == 1:
            return " ".join(entries[0])
        diff_indices = [
            idx
            for idx in range(5)
            if len({entry[idx] for entry in entries}) > 1
        ]
        if len(diff_indices) == 1:
            idx = diff_indices[0]
            if all(entry[idx] != "*" for entry in entries):
                merged_values = ",".join(
                    str(val) for val in sorted(int(entry[idx]) for entry in entries)
                )
                merged = list(entries[0])
                merged[idx] = merged_values
                return " ".join(merged)
        return "; ".join(" ".join(entry) for entry in entries)
    return None


def _has_disallowed_label_char(text: str) -> bool:
    """Return True if label contains control, C1, separator, tag-block, or Cf chars."""
    for ch in text:
        code = ord(ch)
        if (
            code < 32
            or code == 127
            or 0x80 <= code <= 0x9F
            or code in (0x0085, 0x2028, 0x2029)
            or 0xE0000 <= code <= 0xE007F
            or unicodedata.category(ch) == "Cf"
        ):
            return True
    return False


def _parse_launchd_plist_bytes(raw: bytes) -> Optional[Dict[str, str]]:
    """Parse one LaunchDaemons plist into a sanitized discovery candidate.

    Never reads, inspects, stores, or emits EnvironmentVariables.
    """
    if len(raw) > MAX_PLIST_BYTES:
        return None
    try:
        data = plistlib.loads(raw)
    except (
        plistlib.InvalidFileException,
        expat.ExpatError,
        RecursionError,
        ValueError,
        TypeError,
        OverflowError,
        KeyError,
        OSError,
    ):
        return None
    if not isinstance(data, dict):
        return None

    raw_label = data.get("Label")
    if not isinstance(raw_label, str):
        return None
    label = raw_label.strip()
    if not label or label.startswith("com.apple."):
        return None
    if _has_disallowed_label_char(label):
        return None

    schedule_expr: Optional[str] = None
    if "StartCalendarInterval" in data:
        schedule_expr = _calendar_interval_to_cron(data["StartCalendarInterval"])
    if schedule_expr is None and "StartInterval" in data:
        interval = data["StartInterval"]
        if _is_strict_int(interval) and interval > 0:
            schedule_expr = f"every {interval}s"
    if schedule_expr is None:
        return None

    sanitized = _SANITIZE_NAME_RE.sub("-", label).strip(".-") or "daemon"
    digest = hashlib.sha256(f"{label}\0{schedule_expr}".encode("utf-8")).hexdigest()[:8]
    job_key = f"launchd-{sanitized}-{digest}"[:MAX_JOB_KEY_LEN]
    return {
        "job_key": job_key,
        "display_name": label[:MAX_DISPLAY_NAME_LEN],
        "schedule_expr": schedule_expr[:MAX_SCHEDULE_EXPR_LEN],
        "source": "launchd-daemons",
    }


def _discover_launchd_daemons(directory: Path = DEFAULT_LAUNCHD_DIR) -> List[Dict[str, str]]:
    """Safely scan a macOS LaunchDaemons directory for scheduled .plist entries."""
    if any(part.lower() == "launchagents" for part in directory.parts):
        raise ValidationError(
            "Refusing to scan LaunchAgents directory; only system LaunchDaemons are supported."
        )
    try:
        link_stat = os.lstat(directory)
    except OSError as exc:
        raise ValidationError(
            f"LaunchDaemons directory is unavailable: {exc.strerror or exc}."
        ) from exc

    if stat.S_ISLNK(link_stat.st_mode):
        raise ValidationError("LaunchDaemons directory must not be a symlink.")
    if not stat.S_ISDIR(link_stat.st_mode):
        raise ValidationError("LaunchDaemons path must be a directory.")

    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        dir_fd = os.open(directory, dir_flags)
    except OSError as exc:
        raise ValidationError(
            f"Cannot open LaunchDaemons directory: {exc.strerror or exc}."
        ) from exc

    candidates: List[Dict[str, str]] = []
    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        dir_stat = os.fstat(dir_fd)
        if not stat.S_ISDIR(dir_stat.st_mode):
            raise ValidationError("LaunchDaemons path must be a directory.")
        if dir_stat.st_ino != link_stat.st_ino or dir_stat.st_dev != link_stat.st_dev:
            raise ValidationError(
                "LaunchDaemons directory changed during open; refusing to scan."
            )
        try:
            entries = sorted(os.listdir(dir_fd))
        except OSError as exc:
            raise ValidationError(
                f"Cannot list LaunchDaemons directory: {exc.strerror or exc}."
            ) from exc

        for entry_name in entries:
            if not entry_name.endswith(".plist"):
                continue
            if "/" in entry_name or "\x00" in entry_name:
                continue
            try:
                file_fd = os.open(entry_name, file_flags, dir_fd=dir_fd)
            except OSError:
                continue
            try:
                file_stat = os.fstat(file_fd)
                if not stat.S_ISREG(file_stat.st_mode):
                    continue
                if file_stat.st_size > MAX_PLIST_BYTES:
                    continue
                chunks: List[bytes] = []
                total = 0
                oversized = False
                while True:
                    chunk = os.read(file_fd, MAX_PLIST_BYTES + 1 - total)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > MAX_PLIST_BYTES:
                        oversized = True
                        break
                if oversized:
                    continue
                raw = b"".join(chunks)
            except OSError:
                continue
            finally:
                os.close(file_fd)

            candidate = _parse_launchd_plist_bytes(raw)
            if candidate is not None:
                candidates.append(candidate)
                if len(candidates) > MAX_DISCOVER_CANDIDATES:
                    break
    finally:
        os.close(dir_fd)

    return candidates


def _discover_from_source(
    source: str,
    *,
    launchd_dir: Optional[Path] = None,
) -> List[Dict[str, str]]:
    """Run read-only local schedule discovery with minimal subprocess args."""
    if source == "launchd-daemons":
        target_dir = DEFAULT_LAUNCHD_DIR if launchd_dir is None else launchd_dir
        return _discover_launchd_daemons(target_dir)
    if source == "crontab":
        cmd = ["crontab", "-l"]
    elif source == "systemd-user":
        cmd = [
            "systemctl",
            "--user",
            "list-timers",
            "--all",
            "--no-pager",
            "--plain",
            "--no-legend",
        ]
    else:
        raise ValidationError(f"Unsupported discovery source: {source!r}.")

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            shell=False,
        )
    except FileNotFoundError as exc:
        raise ValidationError(f"Discovery command {cmd[0]!r} is not installed on this host.") from exc
    except subprocess.TimeoutExpired as exc:
        raise ValidationError(f"Discovery command {cmd[0]!r} timed out.") from exc
    except OSError as exc:
        raise ValidationError(f"Failed to run discovery command {cmd[0]!r}: {exc}.") from exc

    if result.returncode != 0:
        stderr_lower = (result.stderr or "").lower()
        if source == "crontab" and "no crontab" in stderr_lower:
            return []
        err_msg = (result.stderr or "").strip() or f"exit code {result.returncode}"
        raise ValidationError(f"Discovery command {cmd[0]!r} failed: {err_msg}")

    if source == "crontab":
        return _parse_crontab_lines(result.stdout or "")
    return _parse_systemd_user_timers(result.stdout or "")


def _build_heartbeat_payload(
    *,
    machine_id: str,
    hostname: Optional[str] = None,
    agent_version: Optional[str] = None,
    recorded_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Build and validate a POST /api/v1/machines/heartbeat payload."""
    payload: Dict[str, Any] = {
        "machine_id": _validate_str_field(
            machine_id, "machine_id", min_len=1, max_len=MAX_MACHINE_ID_LEN
        )
    }
    if hostname is not None:
        payload["hostname"] = _validate_str_field(
            hostname, "hostname", max_len=MAX_HOSTNAME_LEN
        )
    if agent_version is not None:
        payload["agent_version"] = _validate_str_field(
            agent_version, "agent_version", max_len=MAX_AGENT_VERSION_LEN
        )
    if recorded_at is not None:
        payload["recorded_at"] = _validate_iso_timestamp(recorded_at, "recorded_at")
    return payload


def _cmd_register(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    base_url = validate_base_url(
        args.url or os.environ.get("ASOF_URL"),
        allow_insecure_http=args.allow_insecure_http,
    )
    timeout = validate_timeout(args.timeout)
    payload = _build_heartbeat_payload(
        machine_id=args.machine_id,
        hostname=args.hostname,
        agent_version=args.agent_version,
        recorded_at=args.recorded_at,
    )
    _serialize_payload(payload)
    api_key = load_api_key(args.credentials_file)
    result = _http_request_json(
        base_url=base_url,
        path="/api/v1/machines/heartbeat",
        method="POST",
        timeout=timeout,
        payload=payload,
        api_key=api_key,
    )
    return EXIT_OK, result


def _cmd_report_run(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    base_url = validate_base_url(
        args.url or os.environ.get("ASOF_URL"),
        allow_insecure_http=args.allow_insecure_http,
    )
    timeout = validate_timeout(args.timeout)
    if args.duration_ms < 0:
        raise ValidationError("--duration-ms must be an integer greater than or equal to 0.")
    payload: Dict[str, Any] = {
        "machine_id": _validate_str_field(
            args.machine_id, "machine_id", min_len=1, max_len=MAX_MACHINE_ID_LEN
        ),
        "job_key": _validate_str_field(
            args.job_key, "job_key", min_len=1, max_len=MAX_JOB_KEY_LEN
        ),
        "status": args.status,
        "duration_ms": args.duration_ms,
        "summary": _validate_str_field(args.summary, "summary", max_len=MAX_SUMMARY_LEN),
    }
    if args.hostname is not None:
        payload["hostname"] = _validate_str_field(
            args.hostname, "hostname", max_len=MAX_HOSTNAME_LEN
        )
    if args.started_at is not None:
        payload["started_at"] = _validate_iso_timestamp(args.started_at, "started_at")
    if args.recorded_at is not None:
        payload["recorded_at"] = _validate_iso_timestamp(args.recorded_at, "recorded_at")
    _serialize_payload(payload)
    api_key = load_api_key(args.credentials_file)
    result = _http_request_json(
        base_url=base_url,
        path="/api/v1/ingest/run",
        method="POST",
        timeout=timeout,
        payload=payload,
        api_key=api_key,
    )
    return EXIT_OK, result


def _cmd_discover(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    base_url = validate_base_url(
        args.url or os.environ.get("ASOF_URL"),
        allow_insecure_http=args.allow_insecure_http,
    )
    timeout = validate_timeout(args.timeout)
    machine_id = _validate_str_field(
        args.machine_id, "machine_id", min_len=1, max_len=MAX_MACHINE_ID_LEN
    )
    payload: Dict[str, Any] = {"machine_id": machine_id}
    if args.hostname is not None:
        payload["hostname"] = _validate_str_field(
            args.hostname, "hostname", max_len=MAX_HOSTNAME_LEN
        )

    if args.launchd_dir is not None and args.source != "launchd-daemons":
        raise ValidationError(
            "--launchd-dir is only valid when used with --source launchd-daemons."
        )

    if args.file is not None:
        candidates = _load_candidates_from_file(args.file)
    elif args.candidate is not None:
        candidates = _load_candidates_from_args(args.candidate)
    else:
        candidates = _discover_from_source(args.source, launchd_dir=args.launchd_dir)

    if not candidates:
        raise ValidationError("No discovery candidates to submit (1..200 required).")
    if len(candidates) > MAX_DISCOVER_CANDIDATES:
        raise ValidationError(
            f"Found {len(candidates)} discovery candidates, exceeding the "
            f"{MAX_DISCOVER_CANDIDATES}-candidate limit."
        )
    payload["candidates"] = candidates
    _serialize_payload(payload)
    api_key = load_api_key(args.credentials_file)
    result = _http_request_json(
        base_url=base_url,
        path="/api/v1/ingest/discover",
        method="POST",
        timeout=timeout,
        payload=payload,
        api_key=api_key,
    )
    return EXIT_OK, result


def _cmd_check(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    base_url = validate_base_url(
        args.url or os.environ.get("ASOF_URL"),
        allow_insecure_http=args.allow_insecure_http,
    )
    timeout = validate_timeout(args.timeout)

    heartbeat_payload: Optional[Dict[str, Any]] = None
    api_key: Optional[str] = None
    if args.auth:
        if not args.machine_id:
            raise ValidationError("--machine-id is required when using --auth with check.")
        heartbeat_payload = _build_heartbeat_payload(
            machine_id=args.machine_id,
            hostname=args.hostname,
            agent_version=__version__,
        )
        _serialize_payload(heartbeat_payload)
        api_key = load_api_key(args.credentials_file)

    healthz = _http_request_json(
        base_url=base_url,
        path="/healthz",
        method="GET",
        timeout=timeout,
    )
    if not args.auth:
        return EXIT_OK, healthz

    heartbeat = _http_request_json(
        base_url=base_url,
        path="/api/v1/machines/heartbeat",
        method="POST",
        timeout=timeout,
        payload=heartbeat_payload,
        api_key=api_key,
    )
    return EXIT_OK, {"status": "ok", "healthz": healthz, "heartbeat": heartbeat}


def _add_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--url",
        help="Monitor origin URL (defaults to ASOF_URL environment variable).",
    )
    parser.add_argument(
        "--credentials-file",
        metavar="PATH",
        help="Path to a mode-0600 (or stricter) file containing the host API key.",
    )
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help="Explicitly allow plain http:// to a non-loopback host (discouraged).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Request timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS:g}).",
    )


def build_parser() -> _SafeArgumentParser:
    """Construct the CLI argument parser."""
    parser = _SafeArgumentParser(
        prog="asof-host-ctl",
        description=(
            "Standalone host CLI for reporting scheduled job telemetry to ASOF Monitor. "
            "Supply the host key via ASOF_API_KEY or --credentials-file (never as a CLI flag)."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    register_parser = subparsers.add_parser(
        "register",
        help="Register or send a heartbeat for this host.",
    )
    _add_common_args(register_parser)
    register_parser.add_argument(
        "--machine-id",
        required=True,
        help="Unique host identifier (1..128 characters).",
    )
    register_parser.add_argument(
        "--hostname",
        help="Optional display hostname (<=128 characters).",
    )
    register_parser.add_argument(
        "--agent-version",
        default=__version__,
        help=f"Optional agent version string (default: {__version__}).",
    )
    register_parser.add_argument(
        "--recorded-at",
        help="Optional timezone-aware ISO-8601 timestamp.",
    )
    register_parser.set_defaults(handler=_cmd_register)

    report_parser = subparsers.add_parser(
        "report-run",
        help="Report the outcome of a scheduled job run.",
    )
    _add_common_args(report_parser)
    report_parser.add_argument(
        "--machine-id",
        required=True,
        help="Unique host identifier (1..128 characters).",
    )
    report_parser.add_argument(
        "--job-key",
        required=True,
        help="Scheduled job identifier (1..256 characters).",
    )
    report_parser.add_argument(
        "--status",
        required=True,
        choices=VALID_RUN_STATUSES,
        help="Run outcome status.",
    )
    report_parser.add_argument(
        "--duration-ms",
        type=int,
        default=0,
        help="Run duration in milliseconds (integer >= 0, default: 0).",
    )
    report_parser.add_argument(
        "--summary",
        default="",
        help="Optional short run summary (<=512 characters).",
    )
    report_parser.add_argument(
        "--hostname",
        help="Optional display hostname (<=128 characters).",
    )
    report_parser.add_argument(
        "--started-at",
        help="Optional timezone-aware ISO-8601 start timestamp.",
    )
    report_parser.add_argument(
        "--recorded-at",
        help="Optional timezone-aware ISO-8601 record timestamp.",
    )
    report_parser.set_defaults(handler=_cmd_report_run)

    discover_parser = subparsers.add_parser(
        "discover",
        help="Submit discovered scheduled job candidates (1..200).",
    )
    _add_common_args(discover_parser)
    discover_parser.add_argument(
        "--machine-id",
        required=True,
        help="Unique host identifier (1..128 characters).",
    )
    discover_parser.add_argument(
        "--hostname",
        help="Optional display hostname (<=128 characters).",
    )
    source_group = discover_parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument(
        "--file",
        metavar="PATH",
        help="Path to a JSON file containing a candidate list or {'candidates': [...]}.",
    )
    source_group.add_argument(
        "--candidate",
        action="append",
        metavar="JSON",
        help="JSON object describing one candidate (repeatable).",
    )
    source_group.add_argument(
        "--source",
        choices=VALID_DISCOVER_SOURCES,
        help="Read-only local schedule source to scan safely.",
    )
    discover_parser.add_argument(
        "--launchd-dir",
        type=Path,
        default=None,
        metavar="PATH",
        help=(
            "Optional directory of macOS LaunchDaemons .plist files "
            "(only valid with --source launchd-daemons; default: /Library/LaunchDaemons)."
        ),
    )
    discover_parser.set_defaults(handler=_cmd_discover)

    check_parser = subparsers.add_parser(
        "check",
        help="Verify monitor /healthz connectivity and optionally authenticated key scope.",
    )
    _add_common_args(check_parser)
    check_parser.add_argument(
        "--machine-id",
        help="Unique host identifier (required when --auth is set).",
    )
    check_parser.add_argument(
        "--hostname",
        help="Optional display hostname (used only with --auth).",
    )
    check_parser.add_argument(
        "--auth",
        action="store_true",
        help="Also verify API key authentication via POST /api/v1/machines/heartbeat.",
    )
    check_parser.set_defaults(handler=_cmd_check)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point returning process exit code 0, 1, or 2."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        _reject_forbidden_secret_flags(raw_argv)
        parser = build_parser()
        args = parser.parse_args(raw_argv)
        handler: Callable[[argparse.Namespace], Tuple[int, Dict[str, Any]]] = args.handler
        exit_code, response = handler(args)
    except SystemExit as exc:
        if exc.code is None:
            return EXIT_OK
        if isinstance(exc.code, int):
            return exc.code
        return EXIT_VALIDATION
    except ValidationError as exc:
        sys.stderr.write(f"error: {_redact_secret(str(exc))}\n")
        return EXIT_VALIDATION
    except TransportError as exc:
        sys.stderr.write(f"error: {_redact_secret(str(exc))}\n")
        return EXIT_HTTP_OR_NETWORK

    sys.stdout.write(json.dumps(response, sort_keys=True) + "\n")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
