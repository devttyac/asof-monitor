"""Layer 1-2 unit and component tests for ASOF Monitor ingest API and host CLI."""

from __future__ import annotations

import ast
import contextlib
import email.message
import hashlib
import io
import json
import os
import plistlib
import re
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi import HTTPException
from fastapi.testclient import TestClient
from pydantic import ValidationError as PydanticValidationError
from starlette.requests import Request

from asof_host_ctl import __version__ as CLI_VERSION
from asof_host_ctl import cli
from asof_monitor import config, main, security, ssrf
from asof_monitor.routers import api_ingest
from asof_monitor.security import generate_host_api_key, parse_host_api_key

# --- Shared Constants & Pure Helpers ---

_REPO_ROOT = Path(__file__).resolve().parents[1]
_HOST_CTL_DIR = _REPO_ROOT / "src" / "asof_host_ctl"
_VALID_TEST_KEY = "asof_hk_0123456789ab_" + ("A" * 43)
_SECRET_SENTINEL = "asof_hk_deadbeef0123_superSecretSentinelValueXYZ9876"


def _make_request(
    *,
    headers: list[tuple[str, str]] | None = None,
    chunks: list[bytes] | None = None,
    method: str = "POST",
    path: str = "/api/v1/ingest/run",
) -> Request:
    """Build an in-memory Starlette Request with exact raw headers and streamed chunks."""
    raw_headers = [
        (name.lower().encode("latin-1"), value.encode("latin-1"))
        for name, value in (headers or [])
    ]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "https",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": raw_headers,
        "client": ("127.0.0.1", 50000),
        "server": ("monitor.example", 443),
    }
    remaining = list(chunks) if chunks is not None else []

    async def receive() -> dict[str, Any]:
        if not remaining:
            return {"type": "http.request", "body": b"", "more_body": False}
        body = remaining.pop(0)
        return {
            "type": "http.request",
            "body": body,
            "more_body": bool(remaining),
        }

    return Request(scope, receive)


def _write_key_file(path: Path, content: str | bytes, mode: int = 0o600) -> Path:
    data = content.encode("utf-8") if isinstance(content, str) else content
    path.write_bytes(data)
    os.chmod(path, mode)
    return path


def _make_http_error(
    url: str,
    code: int,
    reason: str,
    body: bytes = b"",
) -> urllib.error.HTTPError:
    hdrs = email.message.Message()
    hdrs["Content-Type"] = "application/json"
    return urllib.error.HTTPError(url, code, reason, hdrs, io.BytesIO(body))


class _FakeResponse:
    """Minimal context-managed response object for mocking urllib opener.open."""

    def __init__(self, body: bytes) -> None:
        self._buf = io.BytesIO(body)

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None


class _FakeOpener:
    """Minimal opener capturing the outgoing urllib Request without network I/O."""

    def __init__(
        self,
        response: _FakeResponse | None = None,
        error: Exception | None = None,
    ) -> None:
        self._response = response
        self._error = error
        self.captured_request: urllib.request.Request | None = None
        self.captured_timeout: float | None = None

    def open(self, request: urllib.request.Request, timeout: float | None = None) -> _FakeResponse:
        self.captured_request = request
        self.captured_timeout = timeout
        if self._error is not None:
            raise self._error
        assert self._response is not None
        return self._response


# --- Layer 1-2 Unit & Component Tests: api_ingest.py ---


class TestIngestRunRequestSchema:
    """Strict Pydantic validation for IngestRunRequest."""

    def test_valid_minimal_and_defaults(self) -> None:
        model = api_ingest.IngestRunRequest.model_validate(
            {
                "machine_id": "  host-01  ",
                "job_key": "  backup-nightly  ",
                "status": "succeeded",
            }
        )
        assert model.machine_id == "host-01"
        assert model.job_key == "backup-nightly"
        assert model.status == "succeeded"
        assert model.duration_ms == 0
        assert model.summary == ""
        assert model.hostname is None
        assert model.started_at is None
        assert model.recorded_at is None

    def test_valid_full_with_tz_normalization_and_summary_whitespace(self) -> None:
        model = api_ingest.IngestRunRequest.model_validate(
            {
                "machine_id": "mac-mini-01",
                "job_key": "cron-sync-ab12cd34",
                "status": "failed",
                "duration_ms": 1520,
                "summary": "line1\n\tline2\r\n" + ("x" * 498),
                "hostname": "   ",
                "started_at": "2026-12-22T16:00:00+08:00",
                "recorded_at": "2026-12-22T08:05:00Z",
            }
        )
        assert model.duration_ms == 1520
        assert len(model.summary) == 512
        assert model.hostname is None
        assert model.started_at == "2026-12-22T08:00:00Z"
        assert model.recorded_at == "2026-12-22T08:05:00Z"

    def test_extra_field_forbidden(self) -> None:
        with pytest.raises(PydanticValidationError):
            api_ingest.IngestRunRequest.model_validate(
                {
                    "machine_id": "host-01",
                    "job_key": "job-1",
                    "status": "succeeded",
                    "unexpected": True,
                }
            )

    @pytest.mark.parametrize("bad_status", ["ok", "running", "SUCCEEDED", "", 1, None])
    def test_invalid_status_rejected(self, bad_status: Any) -> None:
        with pytest.raises(PydanticValidationError):
            api_ingest.IngestRunRequest.model_validate(
                {
                    "machine_id": "host-01",
                    "job_key": "job-1",
                    "status": bad_status,
                }
            )

    @pytest.mark.parametrize("bad_duration", [True, False, -1, "10", 1.5, None])
    def test_duration_ms_strict_non_negative_int(self, bad_duration: Any) -> None:
        with pytest.raises(PydanticValidationError):
            api_ingest.IngestRunRequest.model_validate(
                {
                    "machine_id": "host-01",
                    "job_key": "job-1",
                    "status": "succeeded",
                    "duration_ms": bad_duration,
                }
            )

    def test_summary_length_cap_512(self) -> None:
        ok = api_ingest.IngestRunRequest.model_validate(
            {
                "machine_id": "host-01",
                "job_key": "job-1",
                "status": "missed",
                "summary": "s" * 512,
            }
        )
        assert len(ok.summary) == 512
        with pytest.raises(PydanticValidationError):
            api_ingest.IngestRunRequest.model_validate(
                {
                    "machine_id": "host-01",
                    "job_key": "job-1",
                    "status": "missed",
                    "summary": "s" * 513,
                }
            )

    @pytest.mark.parametrize("field_name", ["machine_id", "job_key", "hostname"])
    @pytest.mark.parametrize("bad_char", ["\x00", "\x07", "\x1f", "\x7f", "\n", "\r", "\t"])
    def test_control_chars_rejected_in_identifiers_and_hostname(
        self, field_name: str, bad_char: str
    ) -> None:
        payload: dict[str, Any] = {
            "machine_id": "host-01",
            "job_key": "job-1",
            "status": "succeeded",
        }
        payload[field_name] = f"abc{bad_char}def"
        with pytest.raises(PydanticValidationError):
            api_ingest.IngestRunRequest.model_validate(payload)

    @pytest.mark.parametrize("bad_char", ["\x00", "\x07", "\x1b", "\x1f", "\x7f"])
    def test_forbidden_control_chars_rejected_in_summary(self, bad_char: str) -> None:
        with pytest.raises(PydanticValidationError):
            api_ingest.IngestRunRequest.model_validate(
                {
                    "machine_id": "host-01",
                    "job_key": "job-1",
                    "status": "succeeded",
                    "summary": f"ok{bad_char}done",
                }
            )

    @pytest.mark.parametrize("field_name", ["machine_id", "job_key"])
    def test_blank_identifiers_rejected(self, field_name: str) -> None:
        payload: dict[str, Any] = {
            "machine_id": "host-01",
            "job_key": "job-1",
            "status": "succeeded",
        }
        payload[field_name] = "   "
        with pytest.raises(PydanticValidationError):
            api_ingest.IngestRunRequest.model_validate(payload)

    @pytest.mark.parametrize("field_name", ["started_at", "recorded_at"])
    @pytest.mark.parametrize(
        "bad_ts",
        ["2026-12-22T08:00:00", "   ", "not-a-timestamp", "2026-13-01T00:00:00Z"],
    )
    def test_invalid_or_naive_timestamps_rejected(self, field_name: str, bad_ts: str) -> None:
        payload: dict[str, Any] = {
            "machine_id": "host-01",
            "job_key": "job-1",
            "status": "succeeded",
            field_name: bad_ts,
        }
        with pytest.raises(PydanticValidationError):
            api_ingest.IngestRunRequest.model_validate(payload)

    @pytest.mark.parametrize(
        ("field_name", "max_len"),
        [
            ("machine_id", 128),
            ("job_key", 256),
            ("hostname", 128),
        ],
    )
    def test_identifier_max_length_boundaries(self, field_name: str, max_len: int) -> None:
        ok_payload: dict[str, Any] = {
            "machine_id": "host-01",
            "job_key": "job-1",
            "status": "succeeded",
        }
        ok_payload[field_name] = "a" * max_len
        assert len(getattr(api_ingest.IngestRunRequest.model_validate(ok_payload), field_name)) == max_len

        bad_payload = dict(ok_payload)
        bad_payload[field_name] = "a" * (max_len + 1)
        with pytest.raises(PydanticValidationError):
            api_ingest.IngestRunRequest.model_validate(bad_payload)


class TestDiscoveredCandidateInputSchema:
    """Strict Pydantic validation for DiscoveredCandidateInput."""

    def test_valid_and_blank_optionals_normalized(self) -> None:
        model = api_ingest.DiscoveredCandidateInput.model_validate(
            {
                "job_key": "  cron-backup-1234abcd  ",
                "display_name": "   ",
                "schedule_expr": "  0 * * * *  ",
                "source": "   ",
            }
        )
        assert model.job_key == "cron-backup-1234abcd"
        assert model.display_name is None
        assert model.schedule_expr == "0 * * * *"
        assert model.source is None

    def test_extra_field_forbidden(self) -> None:
        with pytest.raises(PydanticValidationError):
            api_ingest.DiscoveredCandidateInput.model_validate(
                {"job_key": "job-1", "command": "/bin/secret"}
            )

    @pytest.mark.parametrize("field_name", ["job_key", "display_name", "schedule_expr", "source"])
    def test_control_chars_rejected(self, field_name: str) -> None:
        payload = {"job_key": "job-1", field_name: "bad\x00value"}
        with pytest.raises(PydanticValidationError):
            api_ingest.DiscoveredCandidateInput.model_validate(payload)

    def test_blank_job_key_rejected(self) -> None:
        with pytest.raises(PydanticValidationError):
            api_ingest.DiscoveredCandidateInput.model_validate({"job_key": "  "})

    def test_max_length_boundaries(self) -> None:
        ok = api_ingest.DiscoveredCandidateInput.model_validate(
            {
                "job_key": "j" * 256,
                "display_name": "d" * 128,
                "schedule_expr": "e" * 128,
                "source": "s" * 64,
            }
        )
        assert len(ok.job_key) == 256
        with pytest.raises(PydanticValidationError):
            api_ingest.DiscoveredCandidateInput.model_validate({"job_key": "j" * 257})
        with pytest.raises(PydanticValidationError):
            api_ingest.DiscoveredCandidateInput.model_validate(
                {"job_key": "ok", "display_name": "d" * 129}
            )
        with pytest.raises(PydanticValidationError):
            api_ingest.DiscoveredCandidateInput.model_validate(
                {"job_key": "ok", "schedule_expr": "e" * 129}
            )
        with pytest.raises(PydanticValidationError):
            api_ingest.DiscoveredCandidateInput.model_validate(
                {"job_key": "ok", "source": "s" * 65}
            )


class TestIngestDiscoverRequestSchema:
    """Strict Pydantic validation for IngestDiscoverRequest."""

    def test_candidates_count_boundaries_1_to_200(self) -> None:
        with pytest.raises(PydanticValidationError):
            api_ingest.IngestDiscoverRequest.model_validate(
                {"machine_id": "host-01", "candidates": []}
            )

        one = api_ingest.IngestDiscoverRequest.model_validate(
            {"machine_id": "host-01", "candidates": [{"job_key": "job-0"}]}
        )
        assert len(one.candidates) == 1

        max_ok = api_ingest.IngestDiscoverRequest.model_validate(
            {
                "machine_id": "host-01",
                "hostname": "  node-a  ",
                "candidates": [{"job_key": f"job-{i}"} for i in range(200)],
            }
        )
        assert len(max_ok.candidates) == 200
        assert max_ok.hostname == "node-a"

        with pytest.raises(PydanticValidationError):
            api_ingest.IngestDiscoverRequest.model_validate(
                {
                    "machine_id": "host-01",
                    "candidates": [{"job_key": f"job-{i}"} for i in range(201)],
                }
            )

    def test_extra_field_and_control_chars_rejected(self) -> None:
        with pytest.raises(PydanticValidationError):
            api_ingest.IngestDiscoverRequest.model_validate(
                {
                    "machine_id": "host-01",
                    "candidates": [{"job_key": "job-0"}],
                    "extra_key": "nope",
                }
            )
        with pytest.raises(PydanticValidationError):
            api_ingest.IngestDiscoverRequest.model_validate(
                {
                    "machine_id": "host\x7f01",
                    "candidates": [{"job_key": "job-0"}],
                }
            )
        with pytest.raises(PydanticValidationError):
            api_ingest.IngestDiscoverRequest.model_validate(
                {
                    "machine_id": "host-01",
                    "hostname": "node\n1",
                    "candidates": [{"job_key": "job-0"}],
                }
            )


class TestMachineHeartbeatRequestSchema:
    """Strict Pydantic validation for MachineHeartbeatRequest."""

    def test_valid_and_tz_aware_recorded_at(self) -> None:
        model = api_ingest.MachineHeartbeatRequest.model_validate(
            {
                "machine_id": "  host-hb  ",
                "hostname": "   ",
                "agent_version": "  0.1.0  ",
                "recorded_at": "2026-12-22T01:30:00-05:00",
            }
        )
        assert model.machine_id == "host-hb"
        assert model.hostname is None
        assert model.agent_version == "0.1.0"
        assert model.recorded_at == "2026-12-22T06:30:00Z"

    def test_extra_field_naive_ts_and_control_chars_rejected(self) -> None:
        with pytest.raises(PydanticValidationError):
            api_ingest.MachineHeartbeatRequest.model_validate(
                {"machine_id": "host-hb", "role": "admin"}
            )
        with pytest.raises(PydanticValidationError):
            api_ingest.MachineHeartbeatRequest.model_validate(
                {"machine_id": "host-hb", "recorded_at": "2026-12-22T08:00:00"}
            )
        with pytest.raises(PydanticValidationError):
            api_ingest.MachineHeartbeatRequest.model_validate(
                {"machine_id": "host-hb", "agent_version": "0.1\x00"}
            )
        with pytest.raises(PydanticValidationError):
            api_ingest.MachineHeartbeatRequest.model_validate(
                {"machine_id": "   "}
            )


class TestContentLengthHeader:
    """Unit tests for _check_content_length_header."""

    @pytest.mark.parametrize(
        "headers",
        [
            [],
            [("Content-Length", "0")],
            [("Content-Length", "65536")],
            [("Content-Length", "128"), ("Content-Length", "128")],
        ],
    )
    def test_valid_content_length_accepted(self, headers: list[tuple[str, str]]) -> None:
        req = _make_request(headers=headers)
        api_ingest._check_content_length_header(req)

    @pytest.mark.parametrize("oversized", ["65537", "1048576"])
    def test_oversized_content_length_raises_413(self, oversized: str) -> None:
        req = _make_request(headers=[("Content-Length", oversized)])
        with pytest.raises(HTTPException) as exc_info:
            api_ingest._check_content_length_header(req)
        assert exc_info.value.status_code == 413
        assert exc_info.value.headers is not None
        assert exc_info.value.headers["Cache-Control"] == "no-store"

    @pytest.mark.parametrize(
        "headers",
        [
            [("Content-Length", "")],
            [("Content-Length", "abc")],
            [("Content-Length", "-1")],
            [("Content-Length", "12.5")],
            [("Content-Length", "100, 200")],
            [("Content-Length", "128"), ("Content-Length", "256")],
        ],
    )
    def test_invalid_or_conflicting_content_length_raises_400(
        self, headers: list[tuple[str, str]]
    ) -> None:
        req = _make_request(headers=headers)
        with pytest.raises(HTTPException) as exc_info:
            api_ingest._check_content_length_header(req)
        assert exc_info.value.status_code == 400
        assert exc_info.value.headers is not None
        assert exc_info.value.headers["Cache-Control"] == "no-store"

    def test_non_ascii_digit_content_length_raises_400(self) -> None:
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "https",
            "path": "/api/v1/ingest/run",
            "raw_path": b"/api/v1/ingest/run",
            "query_string": b"",
            "headers": [(b"content-length", "\u0661\u0662".encode("utf-8"))],
        }
        req = Request(scope)
        with pytest.raises(HTTPException) as exc_info:
            api_ingest._check_content_length_header(req)
        assert exc_info.value.status_code == 400


class TestReadBoundedJson:
    """Async unit tests for _read_bounded_json including CR-SL3-01 RecursionError handling."""

    async def test_exact_65536_byte_payload_accepted(self) -> None:
        prefix = b'{"machine_id":"host-01","pad":"'
        suffix = b'"}'
        pad_len = api_ingest.MAX_INGEST_BODY_BYTES - len(prefix) - len(suffix)
        body = prefix + (b"a" * pad_len) + suffix
        assert len(body) == api_ingest.MAX_INGEST_BODY_BYTES
        req = _make_request(
            headers=[("Content-Length", str(len(body)))],
            chunks=[body[:16384], body[16384:40000], body[40000:]],
        )
        result = await api_ingest._read_bounded_json(req)
        assert result["machine_id"] == "host-01"
        assert len(result["pad"]) == pad_len

    async def test_chunked_payload_over_limit_raises_413(self) -> None:
        # No Content-Length header simulates Transfer-Encoding: chunked.
        req = _make_request(
            chunks=[b"a" * 30000, b"b" * 30000, b"c" * 5537],
        )
        with pytest.raises(HTTPException) as exc_info:
            await api_ingest._read_bounded_json(req)
        assert exc_info.value.status_code == 413

    async def test_empty_body_raises_400(self) -> None:
        req = _make_request(chunks=[b"", b""])
        with pytest.raises(HTTPException) as exc_info:
            await api_ingest._read_bounded_json(req)
        assert exc_info.value.status_code == 400

    async def test_malformed_json_raises_400(self) -> None:
        req = _make_request(chunks=[b"{not-valid-json"])
        with pytest.raises(HTTPException) as exc_info:
            await api_ingest._read_bounded_json(req)
        assert exc_info.value.status_code == 400
        assert exc_info.value.detail == "Malformed JSON payload."

    async def test_invalid_utf8_raises_400(self) -> None:
        req = _make_request(chunks=[b'{"a":"', b"\xff\xfe", b'"}'])
        with pytest.raises(HTTPException) as exc_info:
            await api_ingest._read_bounded_json(req)
        assert exc_info.value.status_code == 400
        assert exc_info.value.detail == "Malformed JSON payload."

    @pytest.mark.parametrize("raw", [b"[1, 2, 3]", b'"text"', b"42", b"true", b"null"])
    async def test_non_dict_json_raises_422(self, raw: bytes) -> None:
        req = _make_request(chunks=[raw])
        with pytest.raises(HTTPException) as exc_info:
            await api_ingest._read_bounded_json(req)
        assert exc_info.value.status_code == 422

    async def test_deeply_nested_json_recursion_error_raises_400(self) -> None:
        # CR-SL3-01: under 65,536 bytes yet exceeds CPython 3.12/3.13 C JSON recursion limit.
        depth = 10_000
        nested_obj = (b'{"a":' * depth) + b"1" + (b"}" * depth)
        assert len(nested_obj) < api_ingest.MAX_INGEST_BODY_BYTES
        req_obj = _make_request(chunks=[nested_obj])
        with pytest.raises(HTTPException) as exc_obj:
            await api_ingest._read_bounded_json(req_obj)
        assert exc_obj.value.status_code == 400
        assert exc_obj.value.detail == "Malformed JSON payload."

        nested_arr = (b"[" * 15_000) + (b"]" * 15_000)
        assert len(nested_arr) < api_ingest.MAX_INGEST_BODY_BYTES
        req_arr = _make_request(chunks=[nested_arr])
        with pytest.raises(HTTPException) as exc_arr:
            await api_ingest._read_bounded_json(req_arr)
        assert exc_arr.value.status_code == 400
        assert exc_arr.value.detail == "Malformed JSON payload."


class TestValidateModel:
    """Unit tests for _validate_model sanitized error output."""

    def test_sanitizes_validation_errors_without_input_echo(self) -> None:
        with pytest.raises(HTTPException) as exc_info:
            api_ingest._validate_model(
                api_ingest.MachineHeartbeatRequest,
                {"machine_id": _SECRET_SENTINEL, "extra_field": _SECRET_SENTINEL},
            )
        assert exc_info.value.status_code == 422
        assert isinstance(exc_info.value.detail, list)
        assert len(exc_info.value.detail) == 1
        err = exc_info.value.detail[0]
        assert set(err.keys()) == {"loc", "msg", "type"}
        assert err["loc"] == ["extra_field"]
        assert _SECRET_SENTINEL not in json.dumps(exc_info.value.detail)


class TestExtractBearerToken:
    """Unit tests for _extract_bearer_token and host key prefix validation."""

    @pytest.mark.parametrize(
        "header_value",
        [
            f"Bearer {_VALID_TEST_KEY}",
            f"bearer {_VALID_TEST_KEY}",
            f"  BEARER {_VALID_TEST_KEY}  ",
        ],
    )
    def test_valid_bearer_header_extracted(self, header_value: str) -> None:
        req = _make_request(headers=[("Authorization", header_value)])
        assert api_ingest._extract_bearer_token(req) == _VALID_TEST_KEY

    @pytest.mark.parametrize(
        "headers",
        [
            [],
            [("Authorization", f"Basic {_VALID_TEST_KEY}")],
            [("Authorization", f"Token {_VALID_TEST_KEY}")],
            [("Authorization", _VALID_TEST_KEY)],
            [("Authorization", "Bearer")],
            [("Authorization", "Bearer   ")],
            [("Authorization", f"Bearer {_VALID_TEST_KEY} extra")],
            [
                ("Authorization", f"Bearer {_VALID_TEST_KEY}"),
                ("Authorization", f"Bearer {_VALID_TEST_KEY}"),
            ],
        ],
    )
    def test_missing_duplicate_wrong_scheme_or_extra_tokens_return_none(
        self, headers: list[tuple[str, str]]
    ) -> None:
        req = _make_request(headers=headers)
        assert api_ingest._extract_bearer_token(req) is None

    def test_malformed_prefix_extracted_then_rejected_by_parse_host_api_key(self) -> None:
        req = _make_request(headers=[("Authorization", "Bearer sk_wrong_prefix_123")])
        token = api_ingest._extract_bearer_token(req)
        assert token == "sk_wrong_prefix_123"
        assert parse_host_api_key(token) is None

        key_prefix, generated = generate_host_api_key()
        assert parse_host_api_key(generated) == (key_prefix, generated)


# --- Layer 1-2 Unit & Component Tests: asof_host_ctl/cli.py ---


class TestStdlibOnlyImports:
    """AST audit confirming zero non-stdlib imports in src/asof_host_ctl/."""

    @pytest.mark.parametrize("filename", ["__init__.py", "cli.py"])
    def test_only_stdlib_and_package_relative_imports(self, filename: str) -> None:
        source_path = _HOST_CTL_DIR / filename
        tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
        non_stdlib: list[str] = []
        bad_relative: list[str] = []

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    if top not in sys.stdlib_module_names:
                        non_stdlib.append(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    if node.level != 1:
                        bad_relative.append(f"level={node.level}:{node.module}")
                    continue
                if node.module is None:
                    non_stdlib.append("<empty>")
                    continue
                top = node.module.split(".", 1)[0]
                if top not in sys.stdlib_module_names:
                    non_stdlib.append(node.module)

        assert non_stdlib == []
        assert bad_relative == []


class TestForbiddenSecretFlags:
    """Ensure secret-bearing CLI flags exit 2 without echoing the secret."""

    @pytest.mark.parametrize("flag", sorted(cli.FORBIDDEN_SECRET_FLAGS))
    @pytest.mark.parametrize("form", ["separate", "equals", "upper_equals"])
    def test_forbidden_flag_exits_2_without_echo(
        self,
        flag: str,
        form: str,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        argv = ["register", "--url", "https://monitor.example", "--machine-id", "host-01"]
        if form == "separate":
            argv.extend([flag, _SECRET_SENTINEL])
        elif form == "equals":
            argv.append(f"{flag}={_SECRET_SENTINEL}")
        else:
            argv.append(f"{flag.upper()}={_SECRET_SENTINEL}")

        exit_code = cli.main(argv)
        captured = capsys.readouterr()
        assert exit_code == cli.EXIT_VALIDATION
        assert _SECRET_SENTINEL not in captured.out
        assert _SECRET_SENTINEL not in captured.err

    def test_double_dash_ends_forbidden_flag_scan(self) -> None:
        cli._reject_forbidden_secret_flags(["--", "--token", "not-a-cli-flag"])

    def test_safe_argument_parser_redacts_api_key_in_error(self) -> None:
        parser = cli._SafeArgumentParser(prog="asof-host-ctl")
        with pytest.raises(cli.ValidationError) as exc_info:
            parser.error(f"invalid value: {_SECRET_SENTINEL}")
        assert _SECRET_SENTINEL not in str(exc_info.value)
        assert "[REDACTED]" in str(exc_info.value)


class TestCredentialsFileCustody:
    """Strict file permission, symlink, format, fallback, and redaction checks."""

    @pytest.mark.parametrize("mode", [0o600, 0o400])
    def test_strict_modes_accepted(self, tmp_path: Path, mode: int) -> None:
        cred_file = _write_key_file(tmp_path / f"key_{oct(mode)}.txt", f"{_VALID_TEST_KEY}\n", mode)
        assert cli.load_api_key(str(cred_file)) == _VALID_TEST_KEY

    @pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o777])
    def test_permissive_modes_rejected(self, tmp_path: Path, mode: int) -> None:
        cred_file = _write_key_file(tmp_path / f"loose_{oct(mode)}.txt", _VALID_TEST_KEY, mode)
        with pytest.raises(cli.ValidationError) as exc_info:
            cli.load_api_key(str(cred_file))
        assert "permissions" in str(exc_info.value).lower()

    def test_symlink_rejected(self, tmp_path: Path) -> None:
        target = _write_key_file(tmp_path / "real.key", _VALID_TEST_KEY, 0o600)
        link = tmp_path / "link.key"
        link.symlink_to(target)
        with pytest.raises(cli.ValidationError) as exc_info:
            cli.load_api_key(str(link))
        assert "symlink" in str(exc_info.value).lower()

    def test_directory_missing_and_empty_path_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(cli.ValidationError):
            cli.load_api_key("")
        with pytest.raises(cli.ValidationError):
            cli.load_api_key(str(tmp_path))
        with pytest.raises(cli.ValidationError):
            cli.load_api_key(str(tmp_path / "nonexistent.key"))

    def test_oversized_and_invalid_utf8_credentials_file_rejected(self, tmp_path: Path) -> None:
        big = _write_key_file(tmp_path / "big.key", "a" * (cli.MAX_CREDENTIALS_FILE_BYTES + 1), 0o600)
        with pytest.raises(cli.ValidationError):
            cli.load_api_key(str(big))

        bad_utf8 = _write_key_file(tmp_path / "bad.key", b"\xff\xfe\x00", 0o600)
        with pytest.raises(cli.ValidationError):
            cli.load_api_key(str(bad_utf8))

    @pytest.mark.parametrize(
        "bad_key",
        [
            "",
            "   ",
            "sk_wrong_prefix_12345",
            "asof_hk_part1 part2",
            "asof_hk_part1\npart2",
        ],
    )
    def test_invalid_api_key_format_rejected(self, tmp_path: Path, bad_key: str) -> None:
        cred_file = _write_key_file(tmp_path / "invalid.key", bad_key, 0o600)
        with pytest.raises(cli.ValidationError):
            cli.load_api_key(str(cred_file))

    def test_env_var_fallback_and_file_precedence(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        env_key = "asof_hk_envkey123456_" + ("E" * 43)
        monkeypatch.setenv("ASOF_API_KEY", env_key)
        assert cli.load_api_key(None) == env_key

        cred_file = _write_key_file(tmp_path / "override.key", _VALID_TEST_KEY, 0o600)
        assert cli.load_api_key(str(cred_file)) == _VALID_TEST_KEY

        monkeypatch.delenv("ASOF_API_KEY", raising=False)
        with pytest.raises(cli.ValidationError):
            cli.load_api_key(None)

    def test_cli_exits_2_on_permissive_credentials_file(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cred_file = _write_key_file(tmp_path / "loose.key", _SECRET_SENTINEL, 0o644)
        code = cli.main(
            [
                "register",
                "--url",
                "https://monitor.example",
                "--machine-id",
                "host-01",
                "--credentials-file",
                str(cred_file),
            ]
        )
        captured = capsys.readouterr()
        assert code == cli.EXIT_VALIDATION
        assert _SECRET_SENTINEL not in captured.out
        assert _SECRET_SENTINEL not in captured.err

    def test_redact_secret_masks_explicit_and_pattern_tokens(self) -> None:
        raw = f"explicit=custom-secret-99 token={_SECRET_SENTINEL}"
        redacted = cli._redact_secret(raw, api_key="custom-secret-99")
        assert redacted == "explicit=[REDACTED] token=[REDACTED]"


class TestTransportSecurity:
    """URL validation, loopback rules, insecure-http gate, timeout, and redirect blocking."""

    def test_non_loopback_http_warns_and_rejected_without_flag(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with pytest.raises(cli.ValidationError):
            cli.validate_base_url("http://monitor.example:8080/", allow_insecure_http=False)
        err = capsys.readouterr().err
        assert err == (
            "warning: insecure http:// transport requested for non-loopback host "
            "'monitor.example'\n"
        )

    def test_non_loopback_http_warns_and_allowed_with_flag(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        normalized = cli.validate_base_url(
            "http://monitor.example:8080/base///",
            allow_insecure_http=True,
        )
        assert normalized == "http://monitor.example:8080/base"
        err = capsys.readouterr().err
        assert "monitor.example" in err

    @pytest.mark.parametrize(
        ("raw_url", "expected"),
        [
            ("http://127.0.0.1:8000/", "http://127.0.0.1:8000"),
            ("http://localhost:8000/api/", "http://localhost:8000/api"),
            ("http://[::1]:8000/", "http://[::1]:8000"),
            ("https://monitor.example/", "https://monitor.example"),
        ],
    )
    def test_loopback_http_and_https_allowed_without_warning(
        self,
        raw_url: str,
        expected: str,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        assert cli.validate_base_url(raw_url, allow_insecure_http=False) == expected
        assert capsys.readouterr().err == ""

    @pytest.mark.parametrize(
        "bad_url",
        [
            None,
            "",
            "   ",
            "ftp://monitor.example",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "monitor.example:8000",
            "https://user:pass@monitor.example",
            "https://user@monitor.example",
            "https://monitor.example?token=1",
            "https://monitor.example#frag",
            "https://monitor.example/bad path",
            "https://monitor.example\n/api",
            "https:///no-host",
            "https://monitor.example:0",
            "https://monitor.example:70000",
            "https://monitor.example:abc",
        ],
    )
    def test_invalid_urls_rejected(self, bad_url: str | None) -> None:
        with pytest.raises(cli.ValidationError):
            cli.validate_base_url(bad_url, allow_insecure_http=True)

    @pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
    def test_no_redirect_handler_refuses_redirects(self, code: int) -> None:
        handler = cli._NoRedirectHandler()
        req = urllib.request.Request("https://monitor.example/api/v1/ingest/run")
        hdrs = email.message.Message()
        hdrs["Location"] = "https://attacker.example/steal"
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            handler.redirect_request(req, io.BytesIO(b""), code, "Redirect", hdrs, hdrs["Location"])
        assert exc_info.value.code == code

    @pytest.mark.parametrize("valid", [0.1, 15.0, 300.0])
    def test_validate_timeout_valid(self, valid: float) -> None:
        assert cli.validate_timeout(valid) == valid

    @pytest.mark.parametrize("invalid", [0.0, -5.0, float("nan"), float("inf"), 300.1])
    def test_validate_timeout_invalid(self, invalid: float) -> None:
        with pytest.raises(cli.ValidationError):
            cli.validate_timeout(invalid)


class TestPayloadAndCandidateCaps:
    """Payload 65,536-byte limit and discovery candidate validation/caps."""

    def test_serialize_payload_boundary_65536(self) -> None:
        base = '{"data":""}'
        exact_pad = cli.MAX_PAYLOAD_BYTES - len(base)
        encoded = cli._serialize_payload({"data": "x" * exact_pad})
        assert len(encoded) == cli.MAX_PAYLOAD_BYTES

        with pytest.raises(cli.ValidationError):
            cli._serialize_payload({"data": "x" * (exact_pad + 1)})

    def test_discover_rejects_0_and_201_candidates_accepts_200(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("ASOF_API_KEY", _VALID_TEST_KEY)
        captured: list[dict[str, Any]] = []

        def fake_request(**kwargs: Any) -> dict[str, Any]:
            captured.append(kwargs)
            return {"status": "ok", "created": len(kwargs["payload"]["candidates"])}

        monkeypatch.setattr(cli, "_http_request_json", fake_request)

        empty_file = tmp_path / "empty.json"
        empty_file.write_text("[]", encoding="utf-8")
        assert (
            cli.main(
                [
                    "discover",
                    "--url",
                    "https://monitor.example",
                    "--machine-id",
                    "host-01",
                    "--file",
                    str(empty_file),
                ]
            )
            == cli.EXIT_VALIDATION
        )

        too_many_file = tmp_path / "many.json"
        too_many_file.write_text(
            json.dumps([{"job_key": f"job-{i}"} for i in range(201)]),
            encoding="utf-8",
        )
        assert (
            cli.main(
                [
                    "discover",
                    "--url",
                    "https://monitor.example",
                    "--machine-id",
                    "host-01",
                    "--file",
                    str(too_many_file),
                ]
            )
            == cli.EXIT_VALIDATION
        )
        assert captured == []

        max_file = tmp_path / "max200.json"
        max_file.write_text(
            json.dumps({"candidates": [{"job_key": f"job-{i}"} for i in range(200)]}),
            encoding="utf-8",
        )
        assert (
            cli.main(
                [
                    "discover",
                    "--url",
                    "https://monitor.example",
                    "--machine-id",
                    "host-01",
                    "--file",
                    str(max_file),
                ]
            )
            == cli.EXIT_OK
        )
        assert len(captured) == 1
        assert len(captured[0]["payload"]["candidates"]) == 200

    @pytest.mark.parametrize(
        "bad_item",
        [
            "not-a-dict",
            {},
            {"job_key": "ok", "command": "rm -rf /"},
            {"job_key": ""},
            {"job_key": 123},
            {"job_key": "j" * 257},
            {"job_key": "ok", "display_name": "d" * 129},
            {"job_key": "ok", "schedule_expr": "e" * 129},
            {"job_key": "ok", "source": "s" * 65},
        ],
    )
    def test_validate_candidate_rejects_invalid_objects(self, bad_item: Any) -> None:
        with pytest.raises(cli.ValidationError):
            cli._validate_candidate(bad_item, 0)

    def test_load_candidates_from_file_errors_and_args(self, tmp_path: Path) -> None:
        oversized = tmp_path / "oversized.json"
        oversized.write_bytes(b"[" + b" " * cli.MAX_CANDIDATES_FILE_BYTES + b"]")
        with pytest.raises(cli.ValidationError):
            cli._load_candidates_from_file(str(oversized))

        wrong_root = tmp_path / "wrong_root.json"
        wrong_root.write_text("42", encoding="utf-8")
        with pytest.raises(cli.ValidationError):
            cli._load_candidates_from_file(str(wrong_root))

        bad_json = tmp_path / "bad.json"
        bad_json.write_text("{broken", encoding="utf-8")
        with pytest.raises(cli.ValidationError):
            cli._load_candidates_from_file(str(bad_json))

        parsed = cli._load_candidates_from_args(['{"job_key":"j1","source":"crontab"}'])
        assert parsed == [{"job_key": "j1", "source": "crontab"}]

        with pytest.raises(cli.ValidationError):
            cli._load_candidates_from_args(["{broken"])


class TestIsoTimestampValidation:
    """Python 3.9 Z-suffix compatible ISO-8601 validation."""

    @pytest.mark.parametrize(
        "valid_ts",
        [
            "2026-12-22T08:00:00Z",
            "2026-12-22T08:00:00z",
            "2026-12-22T16:00:00+08:00",
            "2026-12-22T08:00:00.123456Z",
        ],
    )
    def test_valid_tz_aware_timestamps(self, valid_ts: str) -> None:
        assert cli._validate_iso_timestamp(valid_ts, "recorded_at") == valid_ts

    @pytest.mark.parametrize(
        "invalid_ts",
        [
            "",
            "2026-12-22T08:00:00",
            "2026-12-22T08:00:00Z\n",
            "2026-12-22 08:00:00Z",
            "2026-13-45T00:00:00Z",
            "not-a-date",
        ],
    )
    def test_naive_or_invalid_timestamps_rejected(self, invalid_ts: str) -> None:
        with pytest.raises(cli.ValidationError):
            cli._validate_iso_timestamp(invalid_ts, "recorded_at")


class TestScheduleDiscoveryParsing:
    """Sanitized crontab and systemd-user timer parsing plus safe subprocess invocation."""

    def test_parse_crontab_lines_sanitizes_command_and_hides_secret_args(self) -> None:
        cron_text = "\n".join(
            [
                "# comment line",
                "",
                "MAILTO=admin@example.com",
                "PATH=/usr/bin:/bin",
                "0 2 * * * FOO=bar /usr/local/bin/backup.sh --token super-secret-arg",
                "@daily /usr/bin/python3 /opt/job.py --password=do-not-leak",
                "@unknown /bin/echo skip-me",
                "not enough fields",
            ]
        )
        candidates = cli._parse_crontab_lines(cron_text)
        expected_digest = hashlib.sha256(
            b"0 2 * * *\0FOO=bar /usr/local/bin/backup.sh --token super-secret-arg"
        ).hexdigest()[:8]
        assert len(candidates) == 2
        assert candidates[0] == {
            "job_key": f"cron-backup.sh-{expected_digest}",
            "display_name": "backup.sh",
            "schedule_expr": "0 2 * * *",
            "source": "crontab",
        }
        assert candidates[1]["display_name"] == "python3"
        assert candidates[1]["schedule_expr"] == "@daily"
        serialized = json.dumps(candidates)
        assert "super-secret-arg" not in serialized
        assert "do-not-leak" not in serialized

    def test_parse_systemd_user_timers_extracts_and_sanitizes_unit_names(self) -> None:
        output = "\n".join(
            [
                "Tue 2026-12-22 09:00:00 UTC 5min left  asof_sync@1.timer asof_sync@1.service",
                "n/a                          n/a        cleanup.timer     cleanup.service",
                "header line without timer unit",
                "",
            ]
        )
        candidates = cli._parse_systemd_user_timers(output)
        assert candidates == [
            {
                "job_key": "systemd-user-asof_sync-1.timer",
                "display_name": "asof_sync-1.timer",
                "source": "systemd-user",
            },
            {
                "job_key": "systemd-user-cleanup.timer",
                "display_name": "cleanup.timer",
                "source": "systemd-user",
            },
        ]

    def test_discover_from_source_uses_shell_false_and_handles_errors(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[tuple[list[str], bool]] = []

        def fake_no_crontab(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append((cmd, kwargs["shell"]))
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="no crontab for user")

        monkeypatch.setattr(subprocess, "run", fake_no_crontab)
        assert cli._discover_from_source("crontab") == []
        assert calls == [(["crontab", "-l"], False)]

        def fake_fail(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(cmd, 2, stdout="", stderr="permission denied")

        monkeypatch.setattr(subprocess, "run", fake_fail)
        with pytest.raises(cli.ValidationError):
            cli._discover_from_source("systemd-user")

        def fake_missing(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            raise FileNotFoundError("crontab")

        monkeypatch.setattr(subprocess, "run", fake_missing)
        with pytest.raises(cli.ValidationError):
            cli._discover_from_source("crontab")

        def fake_timeout(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            raise subprocess.TimeoutExpired(cmd, 10)

        monkeypatch.setattr(subprocess, "run", fake_timeout)
        with pytest.raises(cli.ValidationError):
            cli._discover_from_source("crontab")

        with pytest.raises(cli.ValidationError):
            cli._discover_from_source("launchd")


class TestLaunchdDaemonDiscovery:
    """Read-only macOS LaunchDaemons plist discovery and security controls."""

    @staticmethod
    def _write_plist(path: Path, data: dict[str, Any]) -> Path:
        path.write_bytes(plistlib.dumps(data))
        return path

    def test_calendar_interval_single_dict_and_missing_fields_default_to_star(self) -> None:
        assert cli._calendar_interval_to_cron({"Minute": 15, "Hour": 3}) == "15 3 * * *"
        assert (
            cli._calendar_interval_to_cron(
                {"Minute": 0, "Hour": 0, "Day": 1, "Month": 1, "Weekday": 7}
            )
            == "0 0 1 1 7"
        )
        assert cli._calendar_interval_to_cron({}) == "* * * * *"

    def test_calendar_interval_list_of_dicts(self) -> None:
        assert (
            cli._calendar_interval_to_cron(
                [{"Minute": 0, "Hour": 17}, {"Minute": 0, "Hour": 9}]
            )
            == "0 9,17 * * *"
        )
        assert (
            cli._calendar_interval_to_cron(
                [{"Minute": 30, "Hour": 9}, {"Minute": 0, "Hour": 17}]
            )
            == "30 9 * * *; 0 17 * * *"
        )
        assert (
            cli._calendar_interval_to_cron([{"Minute": 5, "Hour": 1}])
            == "5 1 * * *"
        )
        assert cli._calendar_interval_to_cron([]) is None

    @pytest.mark.parametrize(
        "bad_interval",
        [
            {"Minute": True},
            {"Hour": False},
            {"Minute": 60},
            {"Minute": -1},
            {"Hour": 24},
            {"Day": 0},
            {"Day": 32},
            {"Month": 0},
            {"Month": 13},
            {"Weekday": -1},
            {"Weekday": 8},
            {"Hour": "3"},
            [{"Minute": 0}, "not-a-dict"],
            [{"Minute": 0}, {"Hour": 99}],
            "0 * * * *",
            123,
        ],
    )
    def test_calendar_interval_rejects_invalid_types_bools_and_ranges(
        self, bad_interval: Any
    ) -> None:
        assert cli._calendar_interval_to_cron(bad_interval) is None

    def test_start_interval_positive_int_and_rejects_bool_or_non_positive(self) -> None:
        raw_ok = plistlib.dumps({"Label": "com.example.poller", "StartInterval": 300})
        cand = cli._parse_launchd_plist_bytes(raw_ok)
        assert cand is not None
        expected_digest = hashlib.sha256(b"com.example.poller\0every 300s").hexdigest()[:8]
        assert cand == {
            "job_key": f"launchd-com.example.poller-{expected_digest}",
            "display_name": "com.example.poller",
            "schedule_expr": "every 300s",
            "source": "launchd-daemons",
        }

        for bad_val in (True, False, 0, -60, "60", 3.5):
            raw_bad = plistlib.dumps({"Label": "com.example.bad", "StartInterval": bad_val})
            assert cli._parse_launchd_plist_bytes(raw_bad) is None

    def test_skips_apple_unscheduled_invalid_and_control_char_plists(self) -> None:
        assert (
            cli._parse_launchd_plist_bytes(
                plistlib.dumps({"Label": "com.apple.spotlight", "StartInterval": 60})
            )
            is None
        )
        assert (
            cli._parse_launchd_plist_bytes(
                plistlib.dumps({"Label": "com.example.unscheduled"})
            )
            is None
        )
        assert cli._parse_launchd_plist_bytes(b"not a plist") is None
        assert cli._parse_launchd_plist_bytes(plistlib.dumps(["not", "a", "dict"])) is None
        assert (
            cli._parse_launchd_plist_bytes(
                plistlib.dumps({"Label": "   ", "StartInterval": 60})
            )
            is None
        )
        assert (
            cli._parse_launchd_plist_bytes(
                plistlib.dumps({"Label": "com.example.\nbad", "StartInterval": 60})
            )
            is None
        )

    @pytest.mark.parametrize(
        "bad_label",
        [
            "com.example.\u202espoof",
            "com.example.\U000e0041tag",
            "com.example.\x85nel",
            "com.example.\u2028sep",
            "com.example.\u2029psep",
            "com.example.\x9fc1",
        ],
    )
    def test_skips_unicode_bidi_cf_tag_c1_and_separator_labels(
        self, bad_label: str
    ) -> None:
        raw = plistlib.dumps({"Label": bad_label, "StartInterval": 60})
        assert cli._parse_launchd_plist_bytes(raw) is None

    def test_parse_launchd_plist_handles_recursion_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def raise_recursion(_raw: bytes) -> Any:
            raise RecursionError("too deep")

        monkeypatch.setattr(cli.plistlib, "loads", raise_recursion)
        assert cli._parse_launchd_plist_bytes(b"placeholder") is None

    def test_discover_launchd_daemons_rejects_launch_agents_path(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        agents_dir = tmp_path / "LaunchAgents"
        agents_dir.mkdir()
        with pytest.raises(cli.ValidationError, match="LaunchAgents"):
            cli._discover_launchd_daemons(agents_dir)

        monkeypatch.setenv("ASOF_API_KEY", _VALID_TEST_KEY)
        exit_code = cli.main(
            [
                "discover",
                "--url",
                "https://monitor.example",
                "--machine-id",
                "host-01",
                "--source",
                "launchd-daemons",
                "--launchd-dir",
                str(agents_dir),
            ]
        )
        captured = capsys.readouterr()
        assert exit_code == cli.EXIT_VALIDATION
        assert "LaunchAgents" in captured.err

    def test_discover_launchd_daemons_stops_after_max_plus_one(
        self, tmp_path: Path
    ) -> None:
        daemon_dir = tmp_path / "many-daemons"
        daemon_dir.mkdir()
        for idx in range(cli.MAX_DISCOVER_CANDIDATES + 5):
            self._write_plist(
                daemon_dir / f"com.example.job{idx:03d}.plist",
                {"Label": f"com.example.job{idx:03d}", "StartInterval": 60},
            )
        candidates = cli._discover_launchd_daemons(daemon_dir)
        assert len(candidates) == cli.MAX_DISCOVER_CANDIDATES + 1

    def test_discover_launchd_daemons_skips_symlink_oversized_and_strips_env_secrets(
        self, tmp_path: Path
    ) -> None:
        daemon_dir = tmp_path / "daemons"
        daemon_dir.mkdir()
        outside_dir = tmp_path / "outside"
        outside_dir.mkdir()

        secret_value = "launchd-env-secret-must-not-leak-9876"
        self._write_plist(
            daemon_dir / "com.example.backup.plist",
            {
                "Label": "com.example.backup",
                "StartCalendarInterval": {"Hour": 2, "Minute": 30},
                "EnvironmentVariables": {"API_SECRET": secret_value},
            },
        )
        self._write_plist(
            daemon_dir / "com.example.heartbeat.plist",
            {
                "Label": "com.example.heartbeat",
                "StartInterval": 120,
                "EnvironmentVariables": {"TOKEN": secret_value},
            },
        )
        self._write_plist(
            daemon_dir / "com.apple.system.plist",
            {"Label": "com.apple.system", "StartInterval": 60},
        )
        self._write_plist(
            daemon_dir / "com.example.daemon.plist",
            {"Label": "com.example.daemon"},
        )
        (daemon_dir / "ignored.txt").write_text("not a plist", encoding="utf-8")

        target = self._write_plist(
            outside_dir / "com.example.symlink.plist",
            {"Label": "com.example.symlink", "StartInterval": 60},
        )
        (daemon_dir / "com.example.symlink.plist").symlink_to(target)

        oversized_payload = {
            "Label": "com.example.huge",
            "StartInterval": 60,
            "Padding": "x" * (cli.MAX_PLIST_BYTES + 1024),
        }
        oversized_path = self._write_plist(
            daemon_dir / "com.example.huge.plist", oversized_payload
        )
        assert oversized_path.stat().st_size > cli.MAX_PLIST_BYTES

        candidates = cli._discover_launchd_daemons(daemon_dir)
        assert [c["display_name"] for c in candidates] == [
            "com.example.backup",
            "com.example.heartbeat",
        ]
        assert candidates[0]["schedule_expr"] == "30 2 * * *"
        assert candidates[0]["source"] == "launchd-daemons"
        assert candidates[1]["schedule_expr"] == "every 120s"
        assert candidates[1]["source"] == "launchd-daemons"
        assert secret_value not in json.dumps(candidates)

    def test_discover_launchd_daemons_missing_and_symlink_dir_rejected(
        self, tmp_path: Path
    ) -> None:
        with pytest.raises(cli.ValidationError):
            cli._discover_launchd_daemons(tmp_path / "does-not-exist")

        real_dir = tmp_path / "real"
        real_dir.mkdir()
        link_dir = tmp_path / "link"
        link_dir.symlink_to(real_dir)
        with pytest.raises(cli.ValidationError):
            cli._discover_launchd_daemons(link_dir)

    def test_cli_discover_launchd_daemons_dispatch_and_validation(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("ASOF_API_KEY", _VALID_TEST_KEY)
        captured: list[dict[str, Any]] = []

        def fake_request(**kwargs: Any) -> dict[str, Any]:
            captured.append(kwargs)
            return {"status": "ok", "created": len(kwargs["payload"]["candidates"])}

        monkeypatch.setattr(cli, "_http_request_json", fake_request)

        daemon_dir = tmp_path / "LaunchDaemons"
        daemon_dir.mkdir()
        self._write_plist(
            daemon_dir / "com.example.sync.plist",
            {
                "Label": "com.example.sync",
                "StartCalendarInterval": [{"Hour": 8, "Minute": 0}, {"Hour": 20, "Minute": 0}],
            },
        )

        exit_ok = cli.main(
            [
                "discover",
                "--url",
                "https://monitor.example",
                "--machine-id",
                "host-01",
                "--source",
                "launchd-daemons",
                "--launchd-dir",
                str(daemon_dir),
            ]
        )
        assert exit_ok == cli.EXIT_OK
        assert json.loads(capsys.readouterr().out) == {"created": 1, "status": "ok"}
        assert len(captured) == 1
        submitted = captured[0]["payload"]["candidates"]
        assert len(submitted) == 1
        assert submitted[0]["display_name"] == "com.example.sync"
        assert submitted[0]["schedule_expr"] == "0 8,20 * * *"
        assert submitted[0]["source"] == "launchd-daemons"

        exit_missing = cli.main(
            [
                "discover",
                "--url",
                "https://monitor.example",
                "--machine-id",
                "host-01",
                "--source",
                "launchd-daemons",
                "--launchd-dir",
                str(tmp_path / "missing-dir"),
            ]
        )
        assert exit_missing == cli.EXIT_VALIDATION
        capsys.readouterr()

        exit_wrong_source = cli.main(
            [
                "discover",
                "--url",
                "https://monitor.example",
                "--machine-id",
                "host-01",
                "--source",
                "crontab",
                "--launchd-dir",
                str(daemon_dir),
            ]
        )
        assert exit_wrong_source == cli.EXIT_VALIDATION
        capsys.readouterr()


class TestHttpRequestJsonAndCliMain:
    """Mocked transport tests and CLI subcommand dispatch checks (zero network)."""

    def test_http_request_json_redacts_secrets_on_http_and_url_errors(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        http_err = _make_http_error(
            "https://monitor.example/api/v1/ingest/run",
            401,
            f"bad key {_SECRET_SENTINEL}",
            body=f'{{"detail":"rejected {_SECRET_SENTINEL}"}}'.encode("utf-8"),
        )
        opener = _FakeOpener(error=http_err)
        monkeypatch.setattr(cli, "_build_opener", lambda: opener)

        with pytest.raises(cli.TransportError) as exc_info:
            cli._http_request_json(
                base_url="https://monitor.example",
                path="/api/v1/ingest/run",
                method="POST",
                timeout=5.0,
                payload={"machine_id": "host-01"},
                api_key=_SECRET_SENTINEL,
            )
        assert _SECRET_SENTINEL not in str(exc_info.value)
        assert "[REDACTED]" in str(exc_info.value)
        assert opener.captured_request is not None
        assert opener.captured_request.get_header("Authorization") == f"Bearer {_SECRET_SENTINEL}"
        assert opener.captured_timeout == 5.0

        url_opener = _FakeOpener(error=urllib.error.URLError(f"failed {_SECRET_SENTINEL}"))
        monkeypatch.setattr(cli, "_build_opener", lambda: url_opener)
        with pytest.raises(cli.TransportError) as url_exc:
            cli._http_request_json(
                base_url="https://monitor.example",
                path="/healthz",
                method="GET",
                timeout=5.0,
                api_key=_SECRET_SENTINEL,
            )
        assert _SECRET_SENTINEL not in str(url_exc.value)
        assert "[REDACTED]" in str(url_exc.value)

    def test_http_request_json_response_bounds_and_json_errors(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            cli,
            "_build_opener",
            lambda: _FakeOpener(response=_FakeResponse(b"x" * (cli.MAX_RESPONSE_BYTES + 1))),
        )
        with pytest.raises(cli.TransportError):
            cli._http_request_json(
                base_url="https://monitor.example",
                path="/healthz",
                method="GET",
                timeout=5.0,
            )

        monkeypatch.setattr(
            cli, "_build_opener", lambda: _FakeOpener(response=_FakeResponse(b"{bad"))
        )
        with pytest.raises(cli.TransportError):
            cli._http_request_json(
                base_url="https://monitor.example",
                path="/healthz",
                method="GET",
                timeout=5.0,
            )

        monkeypatch.setattr(
            cli, "_build_opener", lambda: _FakeOpener(response=_FakeResponse(b"[1,2]"))
        )
        with pytest.raises(cli.TransportError):
            cli._http_request_json(
                base_url="https://monitor.example",
                path="/healthz",
                method="GET",
                timeout=5.0,
            )

        monkeypatch.setattr(
            cli, "_build_opener", lambda: _FakeOpener(response=_FakeResponse(b""))
        )
        assert (
            cli._http_request_json(
                base_url="https://monitor.example",
                path="/healthz",
                method="GET",
                timeout=5.0,
            )
            == {}
        )

        with pytest.raises(cli.ValidationError):
            cli._http_request_json(
                base_url="ftp://monitor.example",
                path="/healthz",
                method="GET",
                timeout=5.0,
            )

    def test_main_dispatches_register_report_run_and_check(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("ASOF_API_KEY", _VALID_TEST_KEY)
        calls: list[dict[str, Any]] = []

        def fake_request(**kwargs: Any) -> dict[str, Any]:
            calls.append(kwargs)
            return {"status": "ok", "path": kwargs["path"]}

        monkeypatch.setattr(cli, "_http_request_json", fake_request)

        assert (
            cli.main(
                [
                    "register",
                    "--url",
                    "https://monitor.example",
                    "--machine-id",
                    "host-01",
                    "--recorded-at",
                    "2026-12-22T08:00:00Z",
                ]
            )
            == cli.EXIT_OK
        )
        reg_out = json.loads(capsys.readouterr().out)
        assert reg_out == {"path": "/api/v1/machines/heartbeat", "status": "ok"}
        assert calls[-1]["payload"]["agent_version"] == CLI_VERSION

        assert (
            cli.main(
                [
                    "report-run",
                    "--url",
                    "https://monitor.example",
                    "--machine-id",
                    "host-01",
                    "--job-key",
                    "backup",
                    "--status",
                    "succeeded",
                    "--duration-ms",
                    "-5",
                ]
            )
            == cli.EXIT_VALIDATION
        )
        capsys.readouterr()

        assert (
            cli.main(
                [
                    "check",
                    "--url",
                    "https://monitor.example",
                    "--auth",
                ]
            )
            == cli.EXIT_VALIDATION
        )
        capsys.readouterr()

        assert (
            cli.main(
                [
                    "check",
                    "--url",
                    "https://monitor.example",
                    "--machine-id",
                    "host-01",
                    "--auth",
                ]
            )
            == cli.EXIT_OK
        )
        chk_out = json.loads(capsys.readouterr().out)
        assert chk_out == {
            "healthz": {"path": "/healthz", "status": "ok"},
            "heartbeat": {"path": "/api/v1/machines/heartbeat", "status": "ok"},
            "status": "ok",
        }


# --- Layer 3 Integration Tests (TC-9 to TC-11 appended by integration-data-tester) ---

_L3_SECRET = "asof-monitor-layer3-ingest-test-secret-0123456789abcdef"
_L3_PUBLIC_IPV4 = "93.184.216.34"
_L3_FIXED_TIME = 1_790_000_000
_L3_HOST_KEY_RE = re.compile(r"^asof_hk_[A-Za-z0-9_-]{12}_[A-Za-z0-9_-]{43}$")
_L3_CSRF_RE = re.compile(r'name="csrf_token"\s+value="([0-9a-f]{64})"')
_L3_NEW_API_KEY_RE = re.compile(
    r'id="new-host-api-key"[^>]*>\s*(asof_hk_[A-Za-z0-9_-]+)\s*</code>'
)
_L3_RECORD_ITEM_RE = re.compile(r'<li class="record-item[^"]*">.*?</li>', re.DOTALL)
_L3_CLI_BIN = _REPO_ROOT / ".venv" / "bin" / "asof-host-ctl"


def _l3_settings(db_path: Path, *, allow_private_webhooks: bool = False) -> config.Settings:
    return config.Settings(
        db_path=db_path,
        secret_key=_L3_SECRET,
        env="development",
        cookie_secure="false",
        allow_private_webhooks=allow_private_webhooks,
        key_rotation_warn_days=90,
    )


def _l3_utc_iso(dt: datetime | None = None) -> str:
    target = dt or datetime.now(timezone.utc)
    return target.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _l3_execute(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> int:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        cur = conn.execute(sql, params)
        conn.commit()
        return int(cur.lastrowid or 0)
    finally:
        conn.close()


def _l3_query_one(
    db_path: Path, sql: str, params: tuple[Any, ...] = ()
) -> sqlite3.Row | None:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(sql, params).fetchone()
    finally:
        conn.close()


def _l3_query_all(
    db_path: Path, sql: str, params: tuple[Any, ...] = ()
) -> list[sqlite3.Row]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def _l3_raw_db_bytes(db_path: Path) -> bytes:
    """Read SQLite main DB plus WAL/SHM sidecars if present."""
    chunks: list[bytes] = []
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(f"{db_path}{suffix}")
        if candidate.exists():
            chunks.append(candidate.read_bytes())
    return b"".join(chunks)


def _l3_seed_user(
    db_path: Path,
    *,
    username: str = "l3_admin",
    password: str = "l3-admin-strong-password!",
    role_id: str = "admin",
) -> int:
    now_iso = _l3_utc_iso()
    return _l3_execute(
        db_path,
        """
        INSERT INTO users (
            username, password_hash, role_id, mfa_enabled,
            is_active, created_at, updated_at
        )
        VALUES (?, ?, ?, 0, 1, ?, ?)
        """,
        (username, security.hash_password(password), role_id, now_iso, now_iso),
    )


def _l3_csrf(html_text: str) -> str:
    match = _L3_CSRF_RE.search(html_text)
    assert match is not None, "Expected csrf_token hidden input in HTML response"
    return match.group(1)


def _l3_login(client: TestClient | httpx.Client, username: str, password: str) -> httpx.Response:
    login_page = client.get("/login")
    assert login_page.status_code == 200
    csrf = _l3_csrf(login_page.text)
    return client.post(
        "/login",
        data={"csrf_token": csrf, "username": username, "password": password},
        follow_redirects=False,
    )


def _l3_create_host_key(
    client: TestClient | httpx.Client,
    *,
    csrf: str,
    password: str,
    label: str,
    machine_scope: str = "",
) -> tuple[str, httpx.Response]:
    resp = client.post(
        "/admin/keys",
        data={
            "csrf_token": csrf,
            "current_password": password,
            "label": label,
            "machine_scope": machine_scope,
        },
        follow_redirects=False,
    )
    assert resp.status_code == 200
    match = _L3_NEW_API_KEY_RE.search(resp.text)
    assert match is not None, "Expected one-time Host API Key reveal on /admin/keys POST"
    raw_key = match.group(1)
    assert _L3_HOST_KEY_RE.fullmatch(raw_key)
    return raw_key, resp


def _l3_key_row_html(admin_html: str, label: str) -> str:
    matches = [
        block
        for block in _L3_RECORD_ITEM_RE.findall(admin_html)
        if f'<span class="record-title">{label}</span>' in block
    ]
    assert len(matches) == 1, f"Expected exactly one record row for key label {label!r}"
    return matches[0]


def _l3_make_addrinfo(ip: str, port: int) -> tuple[Any, ...]:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sockaddr: tuple[Any, ...] = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
    return (family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)


@contextlib.contextmanager
def _l3_run_uvicorn(app: Any) -> Iterator[tuple[str, int]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    port = int(sock.getsockname()[1])
    uv_config = uvicorn.Config(
        app=app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        access_log=False,
        lifespan="on",
    )
    server = uvicorn.Server(uv_config)
    server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10.0
        while not server.started:
            if not thread.is_alive():
                raise RuntimeError("Uvicorn server thread exited before starting.")
            if time.monotonic() >= deadline:
                raise RuntimeError("Timed out waiting for Uvicorn server to start.")
            time.sleep(0.02)
        yield f"http://127.0.0.1:{port}", port
    finally:
        server.should_exit = True
        thread.join(timeout=10.0)
        sock.close()


def _l3_run_cli(args: list[str], *, tmp_dir: Path | None = None) -> subprocess.CompletedProcess[str]:
    assert _L3_CLI_BIN.exists(), f"Expected CLI executable at {_L3_CLI_BIN}"
    minimal_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "NO_PROXY": "127.0.0.1,localhost,::1",
        "no_proxy": "127.0.0.1,localhost,::1",
    }
    if tmp_dir is not None:
        minimal_env["HOME"] = str(tmp_dir)
        minimal_env["TMPDIR"] = str(tmp_dir)
    return subprocess.run(
        [str(_L3_CLI_BIN), *args],
        env=minimal_env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
        shell=False,
    )


class TestTC9HostKeyLifecycleBoundsRateLimitAndWebhooks:
    """TC-9: Host API key lifecycle, ingestion bounds, CR-SL3-02, rate limit, webhook dispatch."""

    def test_healthz_key_lifecycle_rotation_warning_auth_and_scope(
        self, tmp_path: Path
    ) -> None:
        db_path = tmp_path / "tc9_keys" / "asof.db"
        pw = "tc9-admin-strong-password!"
        app = main.create_app(_l3_settings(db_path))

        with TestClient(app) as client:
            # Unauthenticated GET /healthz returns strictly {"status": "ok"}
            r_health = client.get("/healthz")
            assert r_health.status_code == 200
            assert r_health.json() == {"status": "ok"}

            user_id = _l3_seed_user(db_path, username="tc9_admin", password=pw)
            assert _l3_login(client, "tc9_admin", pw).status_code == 303
            csrf = _l3_csrf(client.get("/admin").text)

            # Create unscoped Host API Key via /admin/keys (shown once, hashed only in DB/WAL/SHM)
            raw_key, r_create = _l3_create_host_key(
                client, csrf=csrf, password=pw, label="fresh-key"
            )
            assert r_create.headers["cache-control"] == "no-store"
            raw_bytes = _l3_raw_db_bytes(db_path)
            assert raw_key.encode("utf-8") not in raw_bytes

            fresh_row = _l3_query_one(
                db_path,
                "SELECT id, key_prefix, key_hash, revoked_at FROM host_api_keys WHERE label = 'fresh-key'",
            )
            assert fresh_row is not None
            fresh_key_id = int(fresh_row["id"])
            assert fresh_row["key_hash"] != raw_key
            assert fresh_row["revoked_at"] is None

            # Subsequent GET /admin never re-displays plaintext secret
            r_admin = client.get("/admin")
            assert r_admin.status_code == 200
            assert raw_key not in r_admin.text
            fresh_html = _l3_key_row_html(r_admin.text, "fresh-key")
            assert "Active" in fresh_html
            assert "Rotate" not in fresh_html

            # Seed a 91-day aged key and scope rotation warning assertion to its row
            aged_created = _l3_utc_iso(datetime.now(timezone.utc) - timedelta(days=91))
            aged_prefix, aged_raw = security.generate_host_api_key()
            _l3_execute(
                db_path,
                """
                INSERT INTO host_api_keys (
                    label, key_prefix, key_hash, machine_scope, created_by, created_at
                )
                VALUES ('aged-91d-key', ?, ?, NULL, ?, ?)
                """,
                (
                    aged_prefix,
                    security.hash_host_api_key(aged_raw, _L3_SECRET),
                    user_id,
                    aged_created,
                ),
            )
            r_admin_aged = client.get("/admin")
            assert r_admin_aged.status_code == 200
            aged_html = _l3_key_row_html(r_admin_aged.text, "aged-91d-key")
            assert "Rotate" in aged_html
            assert "90d" in aged_html
            fresh_html_after = _l3_key_row_html(r_admin_aged.text, "fresh-key")
            assert "Active" in fresh_html_after
            assert "Rotate" not in fresh_html_after

            # Missing / malformed / unknown keys -> 401 + WWW-Authenticate: Bearer
            _, unknown_key = security.generate_host_api_key()
            for auth_headers in (
                {},
                {"Authorization": "Basic abcdef"},
                {"Authorization": "Bearer not-a-valid-host-key"},
                {"Authorization": f"Bearer {unknown_key}"},
            ):
                r_unauth = client.post(
                    "/api/v1/machines/heartbeat",
                    headers=auth_headers,
                    json={"machine_id": "node-a"},
                )
                assert r_unauth.status_code == 401
                assert r_unauth.headers.get("www-authenticate") == "Bearer"

            # Scoped key enforces exact case-sensitive machine_scope match (403 on mismatch)
            scoped_key, _ = _l3_create_host_key(
                client,
                csrf=csrf,
                password=pw,
                label="scoped-node-alpha",
                machine_scope="node-alpha",
            )
            assert (
                client.post(
                    "/api/v1/machines/heartbeat",
                    headers={"Authorization": f"Bearer {scoped_key}"},
                    json={"machine_id": "node-alpha"},
                ).status_code
                == 200
            )
            for wrong_machine in ("Node-Alpha", "NODE-ALPHA", "node-beta"):
                r_scope = client.post(
                    "/api/v1/machines/heartbeat",
                    headers={"Authorization": f"Bearer {scoped_key}"},
                    json={"machine_id": wrong_machine},
                )
                assert r_scope.status_code == 403

            # Revoked key -> immediate 401 + WWW-Authenticate: Bearer
            r_revoke = client.post(
                f"/admin/keys/{fresh_key_id}/revoke",
                data={"csrf_token": csrf, "current_password": pw},
                follow_redirects=False,
            )
            assert r_revoke.status_code == 303
            r_revoked_use = client.post(
                "/api/v1/machines/heartbeat",
                headers={"Authorization": f"Bearer {raw_key}"},
                json={"machine_id": "node-a"},
            )
            assert r_revoked_use.status_code == 401
            assert r_revoked_use.headers.get("www-authenticate") == "Bearer"

    async def test_body_size_limits_content_length_and_chunked_plus_bad_schema(
        self, tmp_path: Path
    ) -> None:
        db_path = tmp_path / "tc9_bounds" / "asof.db"
        pw = "tc9-bounds-strong-password!"
        app = main.create_app(_l3_settings(db_path))

        async def oversized_chunks() -> Any:
            yield (
                b'{"machine_id":"host-bounds","job_key":"job-1",'
                b'"status":"succeeded","summary":"' + (b"a" * 35_000)
            )
            yield (b"b" * 35_000) + b'"}'

        transport = httpx.ASGITransport(app=app)
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=transport, base_url="http://testserver", timeout=10.0
            ) as client:
                _l3_seed_user(db_path, username="tc9_bounds_admin", password=pw)
                login_page = await client.get("/login")
                assert login_page.status_code == 200
                r_login = await client.post(
                    "/login",
                    data={
                        "csrf_token": _l3_csrf(login_page.text),
                        "username": "tc9_bounds_admin",
                        "password": pw,
                    },
                    follow_redirects=False,
                )
                assert r_login.status_code == 303
                admin_page = await client.get("/admin")
                assert admin_page.status_code == 200
                csrf = _l3_csrf(admin_page.text)
                r_key = await client.post(
                    "/admin/keys",
                    data={
                        "csrf_token": csrf,
                        "current_password": pw,
                        "label": "bounds-key",
                        "machine_scope": "",
                    },
                    follow_redirects=False,
                )
                assert r_key.status_code == 200
                match = _L3_NEW_API_KEY_RE.search(r_key.text)
                assert match is not None
                raw_key = match.group(1)
                assert _L3_HOST_KEY_RE.fullmatch(raw_key)
                auth_headers = {"Authorization": f"Bearer {raw_key}"}

                # > 65,536B with explicit Content-Length -> 413 (G2-D4-I-01)
                oversized = json.dumps(
                    {
                        "machine_id": "host-bounds",
                        "job_key": "job-1",
                        "status": "succeeded",
                        "summary": "x" * 70_000,
                    }
                ).encode("utf-8")
                assert len(oversized) > api_ingest.MAX_INGEST_BODY_BYTES
                r_cl = await client.post(
                    "/api/v1/ingest/run",
                    headers={
                        **auth_headers,
                        "Content-Type": "application/json",
                        "Content-Length": str(len(oversized)),
                    },
                    content=oversized,
                )
                assert r_cl.status_code == 413

                # > 65,536B streamed via Transfer-Encoding: chunked (no Content-Length) -> 413
                chunked_req = client.build_request(
                    "POST",
                    "/api/v1/ingest/run",
                    headers={
                        **auth_headers,
                        "Content-Type": "application/json",
                        "Transfer-Encoding": "chunked",
                    },
                    content=oversized_chunks(),
                )
                assert "content-length" not in {k.lower() for k in chunked_req.headers.keys()}
                r_chunked = await client.send(chunked_req)
                assert r_chunked.status_code == 413

                # Bad schemas -> 422
                bad_payloads: list[dict[str, Any]] = [
                    {
                        "machine_id": "host-bounds",
                        "job_key": "job-1",
                        "status": "bogus",
                    },
                    {
                        "machine_id": "host-bounds",
                        "job_key": "job-1",
                        "status": "succeeded",
                        "duration_ms": -1,
                    },
                    {
                        "machine_id": "host-bounds",
                        "job_key": "job-1",
                        "status": "succeeded",
                        "summary": "x" * 513,
                    },
                    {
                        "machine_id": "host-bounds",
                        "job_key": "job-1",
                        "status": "succeeded",
                        "unknown_field": "unexpected",
                    },
                ]
                for payload in bad_payloads:
                    r_bad = await client.post(
                        "/api/v1/ingest/run",
                        headers=auth_headers,
                        json=payload,
                    )
                    assert r_bad.status_code == 422, f"Expected 422 for {payload!r}"

    def test_cr_sl3_02_discover_state_preservation_and_webhook_dispatch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        db_path = tmp_path / "tc9_ingest_wh" / "asof.db"
        pw = "tc9-ingest-strong-password!"
        webhook_url = "https://hooks.example.com/ingest/alert-path?secret=top"
        signing_secret = "whsec_tc9_ingest_signing_secret"
        app = main.create_app(_l3_settings(db_path))

        async def fake_gai(
            self: Any, host: str, port: int, *args: Any, **kwargs: Any
        ) -> list[tuple[Any, ...]]:
            return [_l3_make_addrinfo(_L3_PUBLIC_IPV4, int(port))]

        orig_get_running_loop = ssrf.asyncio.get_running_loop

        def patched_get_running_loop() -> Any:
            loop = orig_get_running_loop()
            monkeypatch.setattr(loop, "getaddrinfo", fake_gai.__get__(loop, loop.__class__))
            return loop

        monkeypatch.setattr(ssrf.asyncio, "get_running_loop", patched_get_running_loop)

        captured_requests: list[httpx.Request] = []

        def mock_handler(request: httpx.Request) -> httpx.Response:
            captured_requests.append(request)
            return httpx.Response(202)

        real_deliver = ssrf.deliver_webhook

        async def wrapped_deliver(*args: Any, **kwargs: Any) -> ssrf.WebhookDeliveryResult:
            kwargs["transport"] = httpx.MockTransport(mock_handler)
            return await real_deliver(*args, **kwargs)

        monkeypatch.setattr(api_ingest, "deliver_webhook", wrapped_deliver)

        with TestClient(app) as client:
            _l3_seed_user(db_path, username="tc9_wh_admin", password=pw)
            assert _l3_login(client, "tc9_wh_admin", pw).status_code == 303
            csrf = _l3_csrf(client.get("/admin").text)
            raw_key, _ = _l3_create_host_key(
                client, csrf=csrf, password=pw, label="ingest-key"
            )
            auth_headers = {"Authorization": f"Bearer {raw_key}"}

            # Seed an enabled encrypted webhook
            now_iso = _l3_utc_iso()
            wh_id = _l3_execute(
                db_path,
                """
                INSERT INTO alert_webhooks (
                    label, url_enc, url_masked, signing_secret_enc, is_enabled, created_at
                )
                VALUES ('Ingest Hook', ?, ?, ?, 1, ?)
                """,
                (
                    security.encrypt_secret(webhook_url, _L3_SECRET, purpose="webhook"),
                    ssrf.mask_webhook_url(webhook_url),
                    security.encrypt_secret(signing_secret, _L3_SECRET, purpose="webhook_sig"),
                    now_iso,
                ),
            )

            # CR-SL3-02a: nonexistent machine -> 404 and 0 rows inserted in machines
            r_no_machine = client.post(
                "/api/v1/ingest/run",
                headers=auth_headers,
                json={
                    "machine_id": "ghost-host",
                    "job_key": "nightly-backup",
                    "status": "succeeded",
                },
            )
            assert r_no_machine.status_code == 404
            assert _l3_query_all(db_path, "SELECT id FROM machines") == []

            # Register existing machine, then verify CR-SL3-02b for unmonitored job
            original_seen = "2026-12-20T01:02:03Z"
            r_hb = client.post(
                "/api/v1/machines/heartbeat",
                headers=auth_headers,
                json={
                    "machine_id": "host-01",
                    "hostname": "original-display-name",
                    "recorded_at": original_seen,
                },
            )
            assert r_hb.status_code == 200
            r_unmonitored = client.post(
                "/api/v1/ingest/run",
                headers=auth_headers,
                json={
                    "machine_id": "host-01",
                    "hostname": "mutated-hostname",
                    "job_key": "unmonitored-job",
                    "status": "failed",
                },
            )
            assert r_unmonitored.status_code == 404
            machine_row = _l3_query_one(
                db_path,
                "SELECT id, display_name, last_seen_at FROM machines WHERE machine_slug = 'host-01'",
            )
            assert machine_row is not None
            machine_id = int(machine_row["id"])
            assert str(machine_row["display_name"]) == "original-display-name"
            assert str(machine_row["last_seen_at"]) == original_seen

            # Discover creates waiting_review candidates
            r_disc1 = client.post(
                "/api/v1/ingest/discover",
                headers=auth_headers,
                json={
                    "machine_id": "host-01",
                    "candidates": [
                        {"job_key": "job-adopt-me", "schedule_expr": "0 * * * *"},
                        {"job_key": "job-dismiss-me", "schedule_expr": "15 * * * *"},
                    ],
                },
            )
            assert r_disc1.status_code == 201
            d1 = r_disc1.json()
            assert d1["created"] == 2
            assert d1["updated"] == 0
            assert d1["already_monitored"] == 0
            assert {c["job_key"]: c["state"] for c in d1["candidates"]} == {
                "job-adopt-me": "waiting_review",
                "job-dismiss-me": "waiting_review",
            }

            # Adopt one candidate via /jobs/adopt and mark the other dismissed
            cand_adopt = _l3_query_one(
                db_path,
                "SELECT id FROM discovered_candidates WHERE machine_id = ? AND job_slug = 'job-adopt-me'",
                (machine_id,),
            )
            assert cand_adopt is not None
            r_adopt = client.post(
                "/jobs/adopt",
                data={
                    "csrf_token": csrf,
                    "candidate_id": str(int(cand_adopt["id"])),
                    "first_run_buffer_hrs": "24",
                },
                follow_redirects=False,
            )
            assert r_adopt.status_code == 303
            _l3_execute(
                db_path,
                """
                UPDATE discovered_candidates
                SET state = 'dismissed'
                WHERE machine_id = ? AND job_slug = 'job-dismiss-me'
                """,
                (machine_id,),
            )

            # Re-discover reports already_monitored for adopted job and preserves dismissed state
            r_disc2 = client.post(
                "/api/v1/ingest/discover",
                headers=auth_headers,
                json={
                    "machine_id": "host-01",
                    "candidates": [
                        {"job_key": "job-adopt-me", "schedule_expr": "0 * * * *"},
                        {"job_key": "job-dismiss-me", "schedule_expr": "30 * * * *"},
                    ],
                },
            )
            assert r_disc2.status_code == 201
            d2 = r_disc2.json()
            assert d2["created"] == 0
            assert d2["updated"] == 1
            assert d2["already_monitored"] == 1
            assert {c["job_key"]: c["state"] for c in d2["candidates"]} == {
                "job-adopt-me": "already_monitored",
                "job-dismiss-me": "dismissed",
            }
            dismissed_row = _l3_query_one(
                db_path,
                "SELECT state, schedule_expr FROM discovered_candidates WHERE machine_id = ? AND job_slug = 'job-dismiss-me'",
                (machine_id,),
            )
            assert dismissed_row is not None
            assert str(dismissed_row["state"]) == "dismissed"
            assert str(dismissed_row["schedule_expr"]) == "30 * * * *"

            # succeeded -> 201, alert_dispatched=False, zero webhook deliveries
            r_ok = client.post(
                "/api/v1/ingest/run",
                headers=auth_headers,
                json={
                    "machine_id": "host-01",
                    "job_key": "job-adopt-me",
                    "status": "succeeded",
                    "duration_ms": 150,
                },
            )
            assert r_ok.status_code == 201
            assert r_ok.json()["alert_dispatched"] is False
            assert len(captured_requests) == 0

            # failed and missed (unmuted & unpaused) -> 201, alert_dispatched=True, webhook sent
            for alert_status in ("failed", "missed"):
                r_alert = client.post(
                    "/api/v1/ingest/run",
                    headers=auth_headers,
                    json={
                        "machine_id": "host-01",
                        "job_key": "job-adopt-me",
                        "status": alert_status,
                        "duration_ms": 200,
                        "summary": f"Simulated {alert_status}",
                    },
                )
                assert r_alert.status_code == 201
                assert r_alert.json()["alert_dispatched"] is True

            assert len(captured_requests) == 2
            for req, expected_status in zip(captured_requests, ("failed", "missed")):
                assert str(req.url) == f"https://{_L3_PUBLIC_IPV4}/ingest/alert-path?secret=top"
                assert req.headers["Host"] == "hooks.example.com"
                assert req.extensions["sni_hostname"] == "hooks.example.com"
                expected_sig = ssrf.sign_webhook_payload(req.content, signing_secret)
                assert req.headers["X-ASOF-Signature-256"] == expected_sig
                body_json = json.loads(req.content.decode("utf-8"))
                assert body_json["event"] == f"asof_monitor.job_{expected_status}"
                assert body_json["machine_id"] == "host-01"
                assert body_json["job_key"] == "job-adopt-me"

            wh_row = _l3_query_one(
                db_path,
                "SELECT last_test_status FROM alert_webhooks WHERE id = ?",
                (wh_id,),
            )
            assert wh_row is not None and int(wh_row["last_test_status"]) == 202

            # Muted job -> failed/missed return 201, alert_dispatched=False, no new delivery
            job_row = _l3_query_one(
                db_path,
                "SELECT id FROM jobs WHERE machine_id = ? AND job_slug = 'job-adopt-me'",
                (machine_id,),
            )
            assert job_row is not None
            job_id = int(job_row["id"])
            future_iso = _l3_utc_iso(datetime.now(timezone.utc) + timedelta(hours=4))
            _l3_execute(
                db_path,
                "UPDATE jobs SET muted_until = ? WHERE id = ?",
                (future_iso, job_id),
            )
            r_muted = client.post(
                "/api/v1/ingest/run",
                headers=auth_headers,
                json={
                    "machine_id": "host-01",
                    "job_key": "job-adopt-me",
                    "status": "failed",
                },
            )
            assert r_muted.status_code == 201
            assert r_muted.json()["alert_dispatched"] is False
            assert len(captured_requests) == 2

            # Paused job (unmuted) -> failed returns 201, alert_dispatched=False, no new delivery
            _l3_execute(
                db_path,
                "UPDATE jobs SET muted_until = NULL, is_paused = 1 WHERE id = ?",
                (job_id,),
            )
            r_paused = client.post(
                "/api/v1/ingest/run",
                headers=auth_headers,
                json={
                    "machine_id": "host-01",
                    "job_key": "job-adopt-me",
                    "status": "missed",
                },
            )
            assert r_paused.status_code == 201
            assert r_paused.json()["alert_dispatched"] is False
            assert len(captured_requests) == 2

    def test_rate_limit_120_allowed_121st_returns_429_persisted(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(security.time, "time", lambda: float(_L3_FIXED_TIME))
        db_path = tmp_path / "tc9_rl" / "asof.db"
        pw = "tc9-rl-strong-password!"
        app = main.create_app(_l3_settings(db_path))

        with TestClient(app) as client:
            _l3_seed_user(db_path, username="tc9_rl_admin", password=pw)
            assert _l3_login(client, "tc9_rl_admin", pw).status_code == 303
            csrf = _l3_csrf(client.get("/admin").text)
            raw_key, _ = _l3_create_host_key(
                client, csrf=csrf, password=pw, label="rl-key"
            )
            key_row = _l3_query_one(
                db_path,
                "SELECT key_prefix FROM host_api_keys WHERE label = 'rl-key'",
            )
            assert key_row is not None
            key_prefix = str(key_row["key_prefix"])
            auth_headers = {"Authorization": f"Bearer {raw_key}"}

            for req_num in range(1, 121):
                resp = client.post(
                    "/api/v1/machines/heartbeat",
                    headers=auth_headers,
                    json={"machine_id": "rl-host"},
                )
                assert resp.status_code == 200, f"Expected 200 on request {req_num}"

            bucket_120 = _l3_query_one(
                db_path,
                "SELECT attempt_count FROM rate_limit_buckets WHERE bucket_key = ?",
                (f"ingest_key:{key_prefix}",),
            )
            assert bucket_120 is not None and int(bucket_120["attempt_count"]) == 120

            r_121 = client.post(
                "/api/v1/machines/heartbeat",
                headers=auth_headers,
                json={"machine_id": "rl-host"},
            )
            assert r_121.status_code == 429
            assert r_121.headers.get("retry-after") is not None
            assert int(r_121.headers["retry-after"]) > 0

            bucket = _l3_query_one(
                db_path,
                "SELECT attempt_count FROM rate_limit_buckets WHERE bucket_key = ?",
                (f"ingest_key:{key_prefix}",),
            )
            assert bucket is not None and int(bucket["attempt_count"]) == 121


class TestTC10LiveUvicornHostCtlE2E:
    """TC-10: Live local Uvicorn server + subprocess asof-host-ctl E2E."""

    def test_host_ctl_end_to_end_lifecycle_and_security_controls(
        self, tmp_path: Path
    ) -> None:
        db_path = tmp_path / "tc10_e2e" / "asof.db"
        pw = "tc10-admin-strong-password!"
        app = main.create_app(_l3_settings(db_path))

        with _l3_run_uvicorn(app) as (base_url, _port):
            with httpx.Client(base_url=base_url, timeout=10.0, trust_env=False) as client:
                _l3_seed_user(db_path, username="tc10_admin", password=pw)
                assert _l3_login(client, "tc10_admin", pw).status_code == 303
                csrf = _l3_csrf(client.get("/admin").text)
                raw_key, _ = _l3_create_host_key(
                    client, csrf=csrf, password=pw, label="cli-e2e-key"
                )
                key_row = _l3_query_one(
                    db_path,
                    "SELECT id FROM host_api_keys WHERE label = 'cli-e2e-key'",
                )
                assert key_row is not None
                key_id = int(key_row["id"])

                cred_0600 = _write_key_file(tmp_path / "host_0600.key", f"{raw_key}\n", 0o600)
                cred_0644 = _write_key_file(tmp_path / "host_0644.key", f"{raw_key}\n", 0o644)
                candidates_file = tmp_path / "candidates.json"
                candidates_file.write_text(
                    json.dumps(
                        {
                            "candidates": [
                                {
                                    "job_key": "nightly-sync",
                                    "display_name": "Nightly Sync",
                                    "schedule_expr": "0 3 * * *",
                                    "source": "crontab",
                                }
                            ]
                        }
                    ),
                    encoding="utf-8",
                )

                # 1. check (unauthenticated)
                p_check = _l3_run_cli(["check", "--url", base_url])
                assert p_check.returncode == 0, p_check.stderr
                assert json.loads(p_check.stdout) == {"status": "ok"}
                assert raw_key not in p_check.stdout
                assert raw_key not in p_check.stderr

                # 2. check --auth
                p_check_auth = _l3_run_cli(
                    [
                        "check",
                        "--url",
                        base_url,
                        "--machine-id",
                        "cli-host",
                        "--auth",
                        "--credentials-file",
                        str(cred_0600),
                    ]
                )
                assert p_check_auth.returncode == 0, p_check_auth.stderr
                assert json.loads(p_check_auth.stdout)["status"] == "ok"
                assert raw_key not in p_check_auth.stdout
                assert raw_key not in p_check_auth.stderr

                # 3. register
                p_reg = _l3_run_cli(
                    [
                        "register",
                        "--url",
                        base_url,
                        "--machine-id",
                        "cli-host",
                        "--hostname",
                        "cli-host.local",
                        "--credentials-file",
                        str(cred_0600),
                    ]
                )
                assert p_reg.returncode == 0, p_reg.stderr
                assert json.loads(p_reg.stdout)["machine_id"] == "cli-host"
                assert raw_key not in p_reg.stdout
                assert raw_key not in p_reg.stderr

                # 4. discover
                p_disc = _l3_run_cli(
                    [
                        "discover",
                        "--url",
                        base_url,
                        "--machine-id",
                        "cli-host",
                        "--file",
                        str(candidates_file),
                        "--credentials-file",
                        str(cred_0600),
                    ]
                )
                assert p_disc.returncode == 0, p_disc.stderr
                assert json.loads(p_disc.stdout)["created"] == 1
                assert raw_key not in p_disc.stdout
                assert raw_key not in p_disc.stderr

                # 5. Adopt candidate via authenticated /jobs/adopt and report-run
                cand_row = _l3_query_one(
                    db_path,
                    "SELECT id FROM discovered_candidates WHERE job_slug = 'nightly-sync'",
                )
                assert cand_row is not None
                dash_csrf = _l3_csrf(client.get("/").text)
                r_adopt = client.post(
                    "/jobs/adopt",
                    data={
                        "csrf_token": dash_csrf,
                        "candidate_id": str(int(cand_row["id"])),
                        "first_run_buffer_hrs": "24",
                    },
                    follow_redirects=False,
                )
                assert r_adopt.status_code == 303

                p_run = _l3_run_cli(
                    [
                        "report-run",
                        "--url",
                        base_url,
                        "--machine-id",
                        "cli-host",
                        "--job-key",
                        "nightly-sync",
                        "--status",
                        "succeeded",
                        "--duration-ms",
                        "321",
                        "--credentials-file",
                        str(cred_0600),
                    ]
                )
                assert p_run.returncode == 0, p_run.stderr
                run_json = json.loads(p_run.stdout)
                assert run_json["status"] == "ok"
                assert run_json["job_key"] == "nightly-sync"
                assert raw_key not in p_run.stdout
                assert raw_key not in p_run.stderr

                # Verify authenticated GET / displays cli-host and nightly-sync
                r_dash = client.get("/")
                assert r_dash.status_code == 200
                assert "cli-host" in r_dash.text
                assert "nightly-sync" in r_dash.text

                # 6. 0644 credentials file -> exit 2 without echoing key
                p_bad_perm = _l3_run_cli(
                    [
                        "register",
                        "--url",
                        base_url,
                        "--machine-id",
                        "cli-host",
                        "--credentials-file",
                        str(cred_0644),
                    ]
                )
                assert p_bad_perm.returncode == 2
                assert raw_key not in p_bad_perm.stdout
                assert raw_key not in p_bad_perm.stderr

                # 7. Non-loopback http:// without --allow-insecure-http -> exit 2 with warning
                p_insecure = _l3_run_cli(
                    [
                        "register",
                        "--url",
                        "http://example.invalid",
                        "--machine-id",
                        "cli-host",
                        "--credentials-file",
                        str(cred_0600),
                    ]
                )
                assert p_insecure.returncode == 2
                assert "warning:" in p_insecure.stderr.lower()
                assert "insecure http://" in p_insecure.stderr.lower()
                assert raw_key not in p_insecure.stdout
                assert raw_key not in p_insecure.stderr

                # 8. Revoke key on /admin -> immediate 401 and CLI exit 1
                admin_csrf = _l3_csrf(client.get("/admin").text)
                r_revoke = client.post(
                    f"/admin/keys/{key_id}/revoke",
                    data={"csrf_token": admin_csrf, "current_password": pw},
                    follow_redirects=False,
                )
                assert r_revoke.status_code == 303

                p_after_revoke = _l3_run_cli(
                    [
                        "register",
                        "--url",
                        base_url,
                        "--machine-id",
                        "cli-host",
                        "--credentials-file",
                        str(cred_0600),
                    ]
                )
                assert p_after_revoke.returncode == 1
                assert "401" in p_after_revoke.stderr
                assert raw_key not in p_after_revoke.stdout
                assert raw_key not in p_after_revoke.stderr


class TestTC11WikiAuthRedirect:
    """TC-11: Unauthenticated GET /wiki redirects to /login."""

    def test_unauthenticated_wiki_redirects_to_login(self, tmp_path: Path) -> None:
        db_path = tmp_path / "tc11_wiki" / "asof.db"
        app = main.create_app(_l3_settings(db_path))

        with TestClient(app) as client:
            _l3_seed_user(db_path, username="tc11_admin", password="tc11-strong-password!")
            resp = client.get("/wiki", follow_redirects=False)
            assert resp.status_code in (302, 303)
            assert resp.headers.get("location") == "/login"
