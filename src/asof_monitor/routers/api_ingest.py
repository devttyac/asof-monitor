"""Authenticated host ingestion API and unauthenticated liveness probe.

API contract for ``asof-host-ctl`` (all ``POST`` endpoints require
``Authorization: Bearer asof_hk_<12>_<43>``, enforce a streamed 65,536-byte
body cap, enforce a 120 req/min per-key fixed-window rate limit, and enforce
optional exact case-sensitive ``machine_scope`` matching):

- ``GET /healthz`` -> ``200 {"status": "ok"}``
- ``POST /api/v1/machines/heartbeat`` -> ``200 {"status": "ok", "machine_id": str, "last_seen_at": str}``
- ``POST /api/v1/ingest/discover`` -> ``201 {"status": "ok", "machine_id": str, "created": int, "updated": int, "already_monitored": int, "candidates": [{"job_key": str, "state": str}]}``
- ``POST /api/v1/ingest/run`` -> ``201 {"status": "ok", "run_id": int, "machine_id": str, "job_key": str, "recorded_at": str, "alert_dispatched": bool}``
  (returns ``404`` when ``(machine_id, job_key)`` is not yet adopted/monitored;
  never auto-adopts discovered candidates).
"""

from __future__ import annotations

import json
import logging
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal, TypeVar

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from asof_monitor.config import Settings
from asof_monitor.db import DatabaseManager
from asof_monitor.main import APP_NAME, get_client_ip, get_db, get_settings
from asof_monitor.security import (
    DecryptionError,
    HostApiKeyRecord,
    check_rate_limit,
    decrypt_secret,
    verify_host_api_key,
)
from asof_monitor.ssrf import (
    WebhookBlockedError,
    WebhookDeliveryError,
    deliver_webhook,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["ingest"])

MAX_INGEST_BODY_BYTES = 65_536
INGEST_RATE_LIMIT = 120
INGEST_RATE_WINDOW_SEC = 60

_NO_STORE_HEADERS = {"Cache-Control": "no-store", "Pragma": "no-cache"}
_BEARER_WWW_AUTH = {"WWW-Authenticate": "Bearer", **_NO_STORE_HEADERS}

_ModelT = TypeVar("_ModelT", bound=BaseModel)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_utc_iso(value: str | None) -> datetime | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Timestamp must not be blank.")
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        raise ValueError("Timestamp must be a valid ISO-8601 string.") from exc
    if parsed.tzinfo is None:
        raise ValueError("Timestamp must include a timezone offset or 'Z'.")
    return parsed.astimezone(timezone.utc)


def _has_control_chars(value: str, *, allow_newlines: bool = False) -> bool:
    for ch in value:
        code = ord(ch)
        if allow_newlines and ch in ("\n", "\r", "\t"):
            continue
        if code < 0x20 or code == 0x7F:
            return True
    return False


def _record_audit(
    conn: sqlite3.Connection,
    *,
    event_type: str,
    target_ref: str | None,
    client_ip: str | None,
) -> None:
    conn.execute(
        """
        INSERT INTO audit_logs (actor_user_id, event_type, target_ref, client_ip, created_at)
        VALUES (NULL, ?, ?, ?, ?)
        """,
        (event_type, target_ref, client_ip or None, _format_utc_iso(_utc_now())),
    )


def _check_content_length_header(request: Request, max_bytes: int = MAX_INGEST_BODY_BYTES) -> None:
    """Fail fast on explicit invalid or oversized ``Content-Length`` headers."""
    values = request.headers.getlist("content-length")
    if not values:
        return
    parsed_lengths: set[int] = set()
    for raw in values:
        token = raw.strip()
        if not token or not token.isascii() or not token.isdigit():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid Content-Length header.",
                headers=_NO_STORE_HEADERS,
            )
        length = int(token)
        if length > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Request payload exceeds {max_bytes} bytes.",
                headers=_NO_STORE_HEADERS,
            )
        parsed_lengths.add(length)
    if len(parsed_lengths) > 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Conflicting Content-Length headers.",
            headers=_NO_STORE_HEADERS,
        )


async def _read_bounded_json(
    request: Request,
    max_bytes: int = MAX_INGEST_BODY_BYTES,
) -> dict[str, Any]:
    """Stream request body enforcing ``max_bytes`` cap even under chunked encoding."""
    _check_content_length_header(request, max_bytes=max_bytes)

    total = 0
    chunks: list[bytes] = []
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Request payload exceeds {max_bytes} bytes.",
                headers=_NO_STORE_HEADERS,
            )
        chunks.append(chunk)

    if total == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request body must be a JSON object.",
            headers=_NO_STORE_HEADERS,
        )

    raw_bytes = b"".join(chunks)
    try:
        decoded = raw_bytes.decode("utf-8")
        payload = json.loads(decoded)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed JSON payload.",
            headers=_NO_STORE_HEADERS,
        ) from exc

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=422,
            detail="JSON payload must be an object.",
            headers=_NO_STORE_HEADERS,
        )
    return payload


def _validate_model(model_cls: type[_ModelT], data: dict[str, Any]) -> _ModelT:
    try:
        return model_cls.model_validate(data)
    except ValidationError as exc:
        sanitized = [
            {
                "loc": [str(part) for part in err.get("loc", ())],
                "msg": str(err.get("msg", "Invalid value.")),
                "type": str(err.get("type", "value_error")),
            }
            for err in exc.errors()
        ]
        raise HTTPException(
            status_code=422,
            detail=sanitized,
            headers=_NO_STORE_HEADERS,
        ) from exc


def _extract_bearer_token(request: Request) -> str | None:
    auth_headers = request.headers.getlist("authorization")
    if len(auth_headers) != 1:
        return None
    parts = auth_headers[0].strip().split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    return parts[1]


async def _authenticate_and_rate_limit(request: Request) -> HostApiKeyRecord:
    """Verify Host API key in constant time and consume one per-key rate-limit slot."""
    db = get_db(request)
    settings = get_settings(request)
    raw_key = _extract_bearer_token(request)

    with db.read_conn() as conn:
        key_record = verify_host_api_key(conn, raw_key, settings.secret_key)

    if key_record is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing Host API key.",
            headers=_BEARER_WWW_AUTH,
        )

    now_iso = _format_utc_iso(_utc_now())
    outcome = "ok"
    retry_after = 0

    async with db.write_tx() as conn:
        row = conn.execute(
            "SELECT revoked_at FROM host_api_keys WHERE id = ?",
            (key_record.id,),
        ).fetchone()
        if row is None or row["revoked_at"] is not None:
            outcome = "unauthorized"
        else:
            rl = check_rate_limit(
                conn,
                f"ingest_key:{key_record.key_prefix}",
                INGEST_RATE_LIMIT,
                INGEST_RATE_WINDOW_SEC,
                consume=True,
            )
            if not rl.allowed:
                outcome = "rate_limited"
                retry_after = rl.retry_after_sec
            else:
                conn.execute(
                    "UPDATE host_api_keys SET last_used_at = ? WHERE id = ?",
                    (now_iso, key_record.id),
                )

    if outcome == "unauthorized":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing Host API key.",
            headers=_BEARER_WWW_AUTH,
        )
    if outcome == "rate_limited":
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded.",
            headers={"Retry-After": str(retry_after), **_NO_STORE_HEADERS},
        )
    return key_record


def _enforce_machine_scope(key_record: HostApiKeyRecord, machine_id: str) -> None:
    if key_record.machine_scope and key_record.machine_scope != machine_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Host API key is not authorized for this machine.",
            headers=_NO_STORE_HEADERS,
        )


def _upsert_machine(
    conn: sqlite3.Connection,
    *,
    machine_slug: str,
    hostname: str | None,
    os_info: str | None,
    seen_iso: str,
) -> int:
    display_name_insert = hostname if hostname else machine_slug
    conn.execute(
        """
        INSERT INTO machines (machine_slug, display_name, os_info, first_seen_at, last_seen_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(machine_slug) DO UPDATE SET
            display_name = COALESCE(?, machines.display_name),
            os_info = COALESCE(?, machines.os_info),
            last_seen_at = excluded.last_seen_at
        """,
        (
            machine_slug,
            display_name_insert,
            os_info,
            seen_iso,
            seen_iso,
            hostname,
            os_info,
        ),
    )
    row = conn.execute(
        "SELECT id FROM machines WHERE machine_slug = ?",
        (machine_slug,),
    ).fetchone()
    assert row is not None
    return int(row["id"])


# ---------------------------------------------------------------------------
# Pydantic Schemas
# ---------------------------------------------------------------------------


class IngestRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    machine_id: str = Field(min_length=1, max_length=128)
    job_key: str = Field(min_length=1, max_length=256)
    status: Literal["succeeded", "failed", "missed"]
    duration_ms: int = Field(default=0, ge=0, strict=True)
    summary: str = Field(default="", max_length=512)
    hostname: str | None = Field(default=None, max_length=128)
    started_at: str | None = Field(default=None, max_length=64)
    recorded_at: str | None = Field(default=None, max_length=64)

    @field_validator("machine_id", "job_key")
    @classmethod
    def _validate_identifier(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or _has_control_chars(cleaned):
            raise ValueError("Identifier must be non-empty and free of control characters.")
        return cleaned

    @field_validator("hostname")
    @classmethod
    def _validate_hostname(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if _has_control_chars(cleaned):
            raise ValueError("Hostname must not contain control characters.")
        return cleaned

    @field_validator("summary")
    @classmethod
    def _validate_summary(cls, value: str) -> str:
        if _has_control_chars(value, allow_newlines=True):
            raise ValueError("Summary must not contain forbidden control characters.")
        return value

    @field_validator("started_at", "recorded_at")
    @classmethod
    def _validate_timestamp(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parsed = _parse_utc_iso(value)
        return _format_utc_iso(parsed) if parsed is not None else None


class DiscoveredCandidateInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    job_key: str = Field(min_length=1, max_length=256)
    display_name: str | None = Field(default=None, max_length=128)
    schedule_expr: str = Field(default="", max_length=128)
    source: str | None = Field(default=None, max_length=64)

    @field_validator("job_key")
    @classmethod
    def _validate_job_key(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or _has_control_chars(cleaned):
            raise ValueError("job_key must be non-empty and free of control characters.")
        return cleaned

    @field_validator("display_name", "source")
    @classmethod
    def _validate_optional_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if _has_control_chars(cleaned):
            raise ValueError("Field must not contain control characters.")
        return cleaned

    @field_validator("schedule_expr")
    @classmethod
    def _validate_schedule_expr(cls, value: str) -> str:
        cleaned = value.strip()
        if _has_control_chars(cleaned):
            raise ValueError("schedule_expr must not contain control characters.")
        return cleaned


class IngestDiscoverRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    machine_id: str = Field(min_length=1, max_length=128)
    hostname: str | None = Field(default=None, max_length=128)
    candidates: list[DiscoveredCandidateInput] = Field(min_length=1, max_length=200)

    @field_validator("machine_id")
    @classmethod
    def _validate_machine_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or _has_control_chars(cleaned):
            raise ValueError("machine_id must be non-empty and free of control characters.")
        return cleaned

    @field_validator("hostname")
    @classmethod
    def _validate_hostname(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if _has_control_chars(cleaned):
            raise ValueError("Hostname must not contain control characters.")
        return cleaned


class MachineHeartbeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    machine_id: str = Field(min_length=1, max_length=128)
    hostname: str | None = Field(default=None, max_length=128)
    agent_version: str | None = Field(default=None, max_length=64)
    recorded_at: str | None = Field(default=None, max_length=64)

    @field_validator("machine_id")
    @classmethod
    def _validate_machine_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or _has_control_chars(cleaned):
            raise ValueError("machine_id must be non-empty and free of control characters.")
        return cleaned

    @field_validator("hostname", "agent_version")
    @classmethod
    def _validate_optional_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if _has_control_chars(cleaned):
            raise ValueError("Field must not contain control characters.")
        return cleaned

    @field_validator("recorded_at")
    @classmethod
    def _validate_timestamp(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parsed = _parse_utc_iso(value)
        return _format_utc_iso(parsed) if parsed is not None else None


# ---------------------------------------------------------------------------
# Background Webhook Alert Dispatch
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _WebhookTargetRow:
    id: int
    url_enc: str
    signing_secret_enc: str | None


async def _dispatch_alert_webhooks(
    *,
    db: DatabaseManager,
    settings: Settings,
    webhooks: list[_WebhookTargetRow],
    alert_payload: dict[str, Any],
    client_ip: str | None,
) -> None:
    """Deliver failure/missed alerts asynchronously without logging URLs or secrets."""
    for target in webhooks:
        now_iso = _format_utc_iso(_utc_now())
        try:
            destination_url = decrypt_secret(
                target.url_enc,
                settings.secret_key,
                purpose="webhook",
            )
            signing_secret: str | None = None
            if target.signing_secret_enc:
                signing_secret = decrypt_secret(
                    target.signing_secret_enc,
                    settings.secret_key,
                    purpose="webhook_sig",
                )
        except DecryptionError:
            logger.warning("Alert webhook %s could not be decrypted.", target.id)
            async with db.write_tx() as conn:
                conn.execute(
                    "UPDATE alert_webhooks SET last_test_status = 0, last_test_at = ? WHERE id = ?",
                    (now_iso, target.id),
                )
                _record_audit(
                    conn,
                    event_type="webhook_alert_failed",
                    target_ref=f"webhook:{target.id}:decrypt_error",
                    client_ip=client_ip,
                )
            continue

        try:
            delivery = await deliver_webhook(
                destination_url,
                alert_payload,
                allow_private_webhooks=settings.allow_private_webhooks,
                signing_secret=signing_secret,
            )
        except WebhookBlockedError:
            logger.warning("Alert webhook %s blocked by SSRF policy.", target.id)
            async with db.write_tx() as conn:
                conn.execute(
                    "UPDATE alert_webhooks SET last_test_status = 0, last_test_at = ? WHERE id = ?",
                    (now_iso, target.id),
                )
                _record_audit(
                    conn,
                    event_type="webhook_alert_blocked",
                    target_ref=f"webhook:{target.id}",
                    client_ip=client_ip,
                )
            continue
        except WebhookDeliveryError:
            logger.warning("Alert webhook %s delivery failed.", target.id)
            async with db.write_tx() as conn:
                conn.execute(
                    "UPDATE alert_webhooks SET last_test_status = 0, last_test_at = ? WHERE id = ?",
                    (now_iso, target.id),
                )
                _record_audit(
                    conn,
                    event_type="webhook_alert_failed",
                    target_ref=f"webhook:{target.id}",
                    client_ip=client_ip,
                )
            continue
        except Exception as exc:
            logger.warning(
                "Alert webhook %s failed with unexpected error (%s).",
                target.id,
                type(exc).__name__,
            )
            async with db.write_tx() as conn:
                conn.execute(
                    "UPDATE alert_webhooks SET last_test_status = 0, last_test_at = ? WHERE id = ?",
                    (now_iso, target.id),
                )
                _record_audit(
                    conn,
                    event_type="webhook_alert_failed",
                    target_ref=f"webhook:{target.id}:unexpected",
                    client_ip=client_ip,
                )
            continue

        async with db.write_tx() as conn:
            conn.execute(
                "UPDATE alert_webhooks SET last_test_status = ?, last_test_at = ? WHERE id = ?",
                (delivery.status_code, _format_utc_iso(_utc_now()), target.id),
            )
            _record_audit(
                conn,
                event_type="webhook_alert_delivered" if delivery.ok else "webhook_alert_failed",
                target_ref=f"webhook:{target.id}:status={delivery.status_code}",
                client_ip=client_ip,
            )


def _is_job_muted(muted_until: str | None, now_dt: datetime) -> bool:
    if not muted_until:
        return False
    try:
        muted_dt = _parse_utc_iso(muted_until)
    except ValueError:
        return False
    return muted_dt > now_dt


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get("/healthz")
async def healthz() -> JSONResponse:
    """Unauthenticated liveness probe returning strictly ``{"status": "ok"}``."""
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content={"status": "ok"},
        headers=_NO_STORE_HEADERS,
    )


@router.post("/api/v1/machines/heartbeat")
async def post_machine_heartbeat(request: Request) -> JSONResponse:
    """Record a machine heartbeat and update ``machines.last_seen_at``."""
    _check_content_length_header(request)
    key_record = await _authenticate_and_rate_limit(request)
    raw_data = await _read_bounded_json(request)
    payload = _validate_model(MachineHeartbeatRequest, raw_data)
    _enforce_machine_scope(key_record, payload.machine_id)

    db = get_db(request)
    seen_iso = payload.recorded_at or _format_utc_iso(_utc_now())
    os_info = f"agent/{payload.agent_version}" if payload.agent_version else None

    async with db.write_tx() as conn:
        _upsert_machine(
            conn,
            machine_slug=payload.machine_id,
            hostname=payload.hostname,
            os_info=os_info,
            seen_iso=seen_iso,
        )

    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content={
            "status": "ok",
            "machine_id": payload.machine_id,
            "last_seen_at": seen_iso,
        },
        headers=_NO_STORE_HEADERS,
    )


@router.post("/api/v1/ingest/discover")
async def post_ingest_discover(request: Request) -> JSONResponse:
    """Record discovered job candidates without resetting existing review states."""
    _check_content_length_header(request)
    key_record = await _authenticate_and_rate_limit(request)
    raw_data = await _read_bounded_json(request)
    payload = _validate_model(IngestDiscoverRequest, raw_data)
    _enforce_machine_scope(key_record, payload.machine_id)

    db = get_db(request)
    now_iso = _format_utc_iso(_utc_now())
    created = 0
    updated = 0
    already_monitored = 0
    results: list[dict[str, str]] = []

    async with db.write_tx() as conn:
        machine_row_id = _upsert_machine(
            conn,
            machine_slug=payload.machine_id,
            hostname=payload.hostname,
            os_info=None,
            seen_iso=now_iso,
        )

        for candidate in payload.candidates:
            job_row = conn.execute(
                "SELECT id FROM jobs WHERE machine_id = ? AND job_slug = ?",
                (machine_row_id, candidate.job_key),
            ).fetchone()
            if job_row is not None:
                already_monitored += 1
                results.append(
                    {"job_key": candidate.job_key, "state": "already_monitored"}
                )
                continue

            existing = conn.execute(
                """
                SELECT id, state, schedule_expr
                FROM discovered_candidates
                WHERE machine_id = ? AND job_slug = ?
                """,
                (machine_row_id, candidate.job_key),
            ).fetchone()

            if existing is None:
                conn.execute(
                    """
                    INSERT INTO discovered_candidates (
                        machine_id, job_slug, schedule_expr, state,
                        first_detected_at, last_detected_at
                    )
                    VALUES (?, ?, ?, 'waiting_review', ?, ?)
                    """,
                    (
                        machine_row_id,
                        candidate.job_key,
                        candidate.schedule_expr,
                        now_iso,
                        now_iso,
                    ),
                )
                created += 1
                results.append(
                    {"job_key": candidate.job_key, "state": "waiting_review"}
                )
            else:
                new_schedule = candidate.schedule_expr or str(existing["schedule_expr"])
                conn.execute(
                    """
                    UPDATE discovered_candidates
                    SET schedule_expr = ?, last_detected_at = ?
                    WHERE id = ?
                    """,
                    (new_schedule, now_iso, int(existing["id"])),
                )
                updated += 1
                results.append(
                    {"job_key": candidate.job_key, "state": str(existing["state"])}
                )

    return JSONResponse(
        status_code=status.HTTP_201_CREATED,
        content={
            "status": "ok",
            "machine_id": payload.machine_id,
            "created": created,
            "updated": updated,
            "already_monitored": already_monitored,
            "candidates": results,
        },
        headers=_NO_STORE_HEADERS,
    )


@router.post("/api/v1/ingest/run")
async def post_ingest_run(
    request: Request,
    background_tasks: BackgroundTasks,
) -> JSONResponse:
    """Ingest a run result for a monitored job and dispatch async failure alerts."""
    _check_content_length_header(request)
    key_record = await _authenticate_and_rate_limit(request)
    raw_data = await _read_bounded_json(request)
    payload = _validate_model(IngestRunRequest, raw_data)
    _enforce_machine_scope(key_record, payload.machine_id)

    db = get_db(request)
    settings = get_settings(request)
    client_ip = get_client_ip(request)
    now_dt = _utc_now()
    now_iso = _format_utc_iso(now_dt)
    recorded_iso = payload.recorded_at or now_iso
    started_iso = payload.started_at or recorded_iso

    job_not_found = False
    run_id = 0
    webhooks_to_send: list[_WebhookTargetRow] = []
    alert_payload: dict[str, Any] | None = None

    async with db.write_tx() as conn:
        machine_row = conn.execute(
            "SELECT id FROM machines WHERE machine_slug = ?",
            (payload.machine_id,),
        ).fetchone()
        job_row = (
            conn.execute(
                """
                SELECT id, display_name, schedule_expr, muted_until, is_paused
                FROM jobs
                WHERE machine_id = ? AND job_slug = ?
                """,
                (int(machine_row["id"]), payload.job_key),
            ).fetchone()
            if machine_row is not None
            else None
        )
        if machine_row is None or job_row is None:
            job_not_found = True
        else:
            _upsert_machine(
                conn,
                machine_slug=payload.machine_id,
                hostname=payload.hostname,
                os_info=None,
                seen_iso=now_iso,
            )
            job_id = int(job_row["id"])
            cur = conn.execute(
                """
                INSERT INTO runs (
                    job_id, status, duration_ms, summary, started_at, recorded_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    payload.status,
                    payload.duration_ms,
                    payload.summary,
                    started_iso,
                    recorded_iso,
                ),
            )
            run_id = int(cur.lastrowid)

            if payload.status in ("failed", "missed"):
                is_paused = int(job_row["is_paused"]) == 1
                is_muted = _is_job_muted(
                    str(job_row["muted_until"]) if job_row["muted_until"] is not None else None,
                    now_dt,
                )
                if not is_paused and not is_muted:
                    webhook_rows = conn.execute(
                        """
                        SELECT id, url_enc, signing_secret_enc
                        FROM alert_webhooks
                        WHERE is_enabled = 1
                        ORDER BY id ASC
                        """
                    ).fetchall()
                    if webhook_rows:
                        settings_row = conn.execute(
                            "SELECT instance_name FROM instance_settings WHERE id = 1"
                        ).fetchone()
                        instance_name = (
                            str(settings_row["instance_name"])
                            if settings_row is not None
                            else APP_NAME
                        )
                        webhooks_to_send = [
                            _WebhookTargetRow(
                                id=int(row["id"]),
                                url_enc=str(row["url_enc"]),
                                signing_secret_enc=(
                                    str(row["signing_secret_enc"])
                                    if row["signing_secret_enc"] is not None
                                    else None
                                ),
                            )
                            for row in webhook_rows
                        ]
                        alert_payload = {
                            "event": f"asof_monitor.job_{payload.status}",
                            "instance_name": instance_name,
                            "machine_id": payload.machine_id,
                            "job_key": payload.job_key,
                            "job_name": str(job_row["display_name"]),
                            "status": payload.status,
                            "duration_ms": payload.duration_ms,
                            "summary": payload.summary,
                            "run_id": run_id,
                            "recorded_at": recorded_iso,
                        }

    if job_not_found:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Job is not monitored on this machine.",
            headers=_NO_STORE_HEADERS,
        )

    alert_dispatched = False
    if webhooks_to_send and alert_payload is not None:
        background_tasks.add_task(
            _dispatch_alert_webhooks,
            db=db,
            settings=settings,
            webhooks=webhooks_to_send,
            alert_payload=alert_payload,
            client_ip=client_ip,
        )
        alert_dispatched = True

    return JSONResponse(
        status_code=status.HTTP_201_CREATED,
        content={
            "status": "ok",
            "run_id": run_id,
            "machine_id": payload.machine_id,
            "job_key": payload.job_key,
            "recorded_at": recorded_iso,
            "alert_dispatched": alert_dispatched,
        },
        headers=_NO_STORE_HEADERS,
    )
