"""Administrator security and settings routes for ASOF Monitor."""

from __future__ import annotations

import html
import sqlite3
import zoneinfo
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Form, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from jinja2 import TemplateNotFound

from asof_monitor.main import (
    APP_NAME,
    PREPAINT_THEME_SCRIPT,
    get_client_ip,
    get_current_session_and_user,
    get_db,
    get_settings,
    get_templates,
    has_any_user,
)
from asof_monitor.security import (
    DecryptionError,
    build_totp_uri,
    check_rate_limit,
    constant_time_eq,
    decrypt_secret,
    encrypt_secret,
    generate_host_api_key,
    generate_recovery_codes,
    generate_totp_secret,
    hash_host_api_key,
    hash_password,
    is_key_rotation_due,
    reset_rate_limit,
    revoke_other_user_sessions,
    store_recovery_codes,
    verify_csrf_token,
    verify_password,
    verify_totp_code,
)
from asof_monitor.ssrf import (
    WebhookBlockedError,
    WebhookDeliveryError,
    deliver_webhook,
    mask_webhook_url,
    validate_and_pin_url,
)

router = APIRouter(tags=["admin"])

_ADMIN_REAUTH_LIMIT = 10
_ADMIN_REAUTH_WINDOW_SEC = 900
_MIN_PASSWORD_LEN = 12
_MAX_LABEL_LEN = 80
_MAX_SCOPE_LEN = 128
_MAX_FIRST_RUN_BUFFER_HRS = 8760
_MAX_MUTE_HOURS = 168
_TRUTHY_CONFIRM = frozenset({"true", "1", "yes", "on"})

COMMON_TIMEZONES: tuple[str, ...] = (
    "UTC",
    "America/New_York",
    "America/Chicago",
    "America/Denver",
    "America/Los_Angeles",
    "Europe/London",
    "Europe/Berlin",
    "Europe/Paris",
    "Asia/Tokyo",
    "Asia/Seoul",
    "Asia/Hong_Kong",
    "Australia/Sydney",
)

_NOTICE_MESSAGES: dict[str, str] = {
    "password_updated": "Password updated and other sessions signed out.",
    "mfa_enabled": "Two-factor authentication is now enabled.",
    "mfa_disabled": "Two-factor authentication has been disabled.",
    "key_revoked": "Host API key revoked.",
    "webhook_saved": "Alert webhook saved.",
    "webhook_tested": "Test alert delivered successfully.",
    "webhook_deleted": "Alert webhook deleted.",
    "settings_saved": "Instance settings updated.",
}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _format_manual_totp_secret(secret: str) -> str:
    cleaned = secret.strip().upper().replace(" ", "")
    return " ".join(cleaned[idx : idx + 4] for idx in range(0, len(cleaned), 4))


def _admin_reauth_bucket(user_id: int, client_ip: str) -> str:
    return f"admin_reauth:{user_id}:{client_ip}"


def _record_audit(
    conn: sqlite3.Connection,
    *,
    actor_user_id: int | None,
    event_type: str,
    target_ref: str | None,
    client_ip: str | None,
) -> None:
    conn.execute(
        """
        INSERT INTO audit_logs (actor_user_id, event_type, target_ref, client_ip, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (actor_user_id, event_type, target_ref, client_ip or None, _format_utc_iso(_utc_now())),
    )


def _simple_error_page(title: str, message: str, status_code: int) -> HTMLResponse:
    escaped_title = html.escape(title, quote=True)
    escaped_message = html.escape(message, quote=True)
    doc = (
        "<!DOCTYPE html>"
        '<html lang="en">'
        "<head>"
        '<meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{escaped_title}</title>"
        f"<script>{PREPAINT_THEME_SCRIPT}</script>"
        "</head>"
        "<body><main>"
        f"<h1>{escaped_title}</h1>"
        f'<p role="alert">{escaped_message}</p>'
        '<p><a href="/">Back to dashboard</a></p>'
        "</main></body></html>"
    )
    return HTMLResponse(content=doc, status_code=status_code)


async def _require_admin_page(
    request: Request,
) -> tuple[tuple[Any, Any] | None, Response | None]:
    db = get_db(request)
    if not has_any_user(db):
        return None, RedirectResponse(url="/setup", status_code=status.HTTP_303_SEE_OTHER)

    auth_ctx = await get_current_session_and_user(request, touch=True)
    if auth_ctx is None or auth_ctx[0].auth_stage != "authenticated":
        return None, RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)

    _session, user = auth_ctx

    if user.role_id != "admin" or user.is_active != 1:
        return None, _simple_error_page(
            "Forbidden",
            "Administrator access required.",
            status.HTTP_403_FORBIDDEN,
        )

    return auth_ctx, None


def _load_admin_context(
    conn: sqlite3.Connection,
    user: Any,
    csrf_token: str,
    settings: Any,
    *,
    notice: str | None = None,
    error: str | None = None,
    recovery_codes: list[str] | None = None,
    new_api_key: str | None = None,
    pending_mfa_secret: str | None = None,
    pending_otpauth_uri: str | None = None,
) -> dict[str, Any]:
    settings_row = conn.execute(
        """
        SELECT id, instance_name, display_timezone,
               default_first_run_buffer_hrs, default_mute_hours, updated_at
        FROM instance_settings
        WHERE id = 1
        """
    ).fetchone()
    if settings_row is None:
        instance_settings = {
            "id": 1,
            "instance_name": APP_NAME,
            "display_timezone": "UTC",
            "default_first_run_buffer_hrs": 24,
            "default_mute_hours": 8,
            "updated_at": "",
        }
    else:
        instance_settings = {
            "id": int(settings_row["id"]),
            "instance_name": str(settings_row["instance_name"]),
            "display_timezone": str(settings_row["display_timezone"]),
            "default_first_run_buffer_hrs": int(settings_row["default_first_run_buffer_hrs"]),
            "default_mute_hours": int(settings_row["default_mute_hours"]),
            "updated_at": str(settings_row["updated_at"]),
        }

    user_row = conn.execute(
        """
        SELECT mfa_enabled, totp_secret_enc
        FROM users
        WHERE id = ?
        """,
        (user.id,),
    ).fetchone()
    mfa_enabled = bool(user_row is not None and int(user_row["mfa_enabled"]) == 1)
    has_pending_mfa = bool(
        user_row is not None and not mfa_enabled and user_row["totp_secret_enc"]
    )

    rc_row = conn.execute(
        """
        SELECT COUNT(*) AS cnt
        FROM recovery_codes
        WHERE user_id = ? AND used_at IS NULL
        """,
        (user.id,),
    ).fetchone()
    unused_recovery_codes_count = int(rc_row["cnt"]) if rc_row is not None else 0

    key_rows = conn.execute(
        """
        SELECT id, label, key_prefix, machine_scope, created_by,
               created_at, last_used_at, revoked_at
        FROM host_api_keys
        ORDER BY created_at DESC, id DESC
        """
    ).fetchall()
    host_api_keys: list[dict[str, Any]] = []
    for row in key_rows:
        created_at = str(row["created_at"])
        revoked_at = str(row["revoked_at"]) if row["revoked_at"] is not None else None
        host_api_keys.append(
            {
                "id": int(row["id"]),
                "label": str(row["label"]),
                "key_prefix": str(row["key_prefix"]),
                "machine_scope": str(row["machine_scope"]) if row["machine_scope"] is not None else None,
                "created_by": int(row["created_by"]),
                "created_at": created_at,
                "last_used_at": str(row["last_used_at"]) if row["last_used_at"] is not None else None,
                "revoked_at": revoked_at,
                "is_rotation_due": (
                    revoked_at is None
                    and is_key_rotation_due(created_at, settings.key_rotation_warn_days)
                ),
            }
        )

    webhook_rows = conn.execute(
        """
        SELECT id, label, url_masked, is_enabled, last_test_status, last_test_at, created_at
        FROM alert_webhooks
        ORDER BY id ASC
        """
    ).fetchall()
    alert_webhooks: list[dict[str, Any]] = [
        {
            "id": int(row["id"]),
            "label": str(row["label"]),
            "url_masked": str(row["url_masked"]),
            "is_enabled": int(row["is_enabled"]) == 1,
            "last_test_status": int(row["last_test_status"]) if row["last_test_status"] is not None else None,
            "last_test_at": str(row["last_test_at"]) if row["last_test_at"] is not None else None,
            "created_at": str(row["created_at"]),
        }
        for row in webhook_rows
    ]

    machine_rows = conn.execute(
        "SELECT machine_slug, display_name FROM machines ORDER BY display_name ASC, id ASC"
    ).fetchall()
    machine_scopes = [
        {"machine_slug": str(r["machine_slug"]), "display_name": str(r["display_name"])}
        for r in machine_rows
    ]

    manual_totp_secret = (
        _format_manual_totp_secret(pending_mfa_secret) if pending_mfa_secret else None
    )

    return {
        "user": user,
        "csrf_token": csrf_token,
        "instance_settings": instance_settings,
        "mfa_enabled": mfa_enabled,
        "has_pending_mfa": has_pending_mfa,
        "unused_recovery_codes_count": unused_recovery_codes_count,
        "host_api_keys": host_api_keys,
        "alert_webhooks": alert_webhooks,
        "machine_scopes": machine_scopes,
        "common_timezones": COMMON_TIMEZONES,
        "key_rotation_warn_days": settings.key_rotation_warn_days,
        "allow_private_webhooks": settings.allow_private_webhooks,
        "notice": notice,
        "error": error,
        "recovery_codes": recovery_codes,
        "new_api_key": new_api_key,
        "pending_mfa_secret": pending_mfa_secret,
        "manual_totp_secret": manual_totp_secret,
        "pending_otpauth_uri": pending_otpauth_uri,
    }


def _admin_fallback_html(context: dict[str, Any], *, status_code: int) -> HTMLResponse:
    user = context["user"]
    escaped_user = html.escape(user.username, quote=True)
    escaped_csrf = html.escape(str(context["csrf_token"]), quote=True)
    notice = context.get("notice")
    error = context.get("error")
    recovery_codes = context.get("recovery_codes")
    new_api_key = context.get("new_api_key")
    manual_secret = context.get("manual_totp_secret")
    otpauth_uri = context.get("pending_otpauth_uri")

    notice_html = f'<p role="status">{html.escape(str(notice), quote=True)}</p>' if notice else ""
    error_html = f'<p role="alert">{html.escape(str(error), quote=True)}</p>' if error else ""

    mfa_setup_html = ""
    if manual_secret and otpauth_uri:
        mfa_setup_html = (
            "<section><h2>Authenticator Setup</h2>"
            "<p>Enter this setup key in your authenticator app (RFC 6238, 6-digit, 30s):</p>"
            f"<p><code>{html.escape(str(manual_secret), quote=True)}</code></p>"
            f"<p><code>{html.escape(str(otpauth_uri), quote=True)}</code></p>"
            "</section>"
        )

    recovery_html = ""
    if recovery_codes:
        items = "".join(f"<li><code>{html.escape(str(code), quote=True)}</code></li>" for code in recovery_codes)
        recovery_html = (
            "<section><h2>Recovery Codes</h2>"
            "<p>Save these recovery codes now. They will not be shown again.</p>"
            f"<ul>{items}</ul></section>"
        )

    new_key_html = ""
    if new_api_key:
        new_key_html = (
            "<section><h2>New Host API Key</h2>"
            "<p>Copy this key now. It will not be shown again.</p>"
            f"<p><code>{html.escape(str(new_api_key), quote=True)}</code></p></section>"
        )

    keys_list = "".join(
        f"<li>{html.escape(str(k['label']), quote=True)} — "
        f"<code>asof_hk_{html.escape(str(k['key_prefix']), quote=True)}_...</code>"
        f"{' (revoked)' if k['revoked_at'] else ''}</li>"
        for k in context["host_api_keys"]
    )
    webhooks_list = "".join(
        f"<li>{html.escape(str(w['label']), quote=True)} — "
        f"<code>{html.escape(str(w['url_masked']), quote=True)}</code></li>"
        for w in context["alert_webhooks"]
    )

    body = (
        f"<h1>{html.escape(APP_NAME)} — Admin</h1>"
        f"<p>Signed in as {escaped_user}.</p>"
        f"{notice_html}{error_html}"
        f"{mfa_setup_html}{recovery_html}{new_key_html}"
        f"<section><h2>Host API Keys</h2><ul>{keys_list}</ul></section>"
        f"<section><h2>Alert Webhooks</h2><ul>{webhooks_list}</ul></section>"
        '<form method="post" action="/logout">'
        f'<input type="hidden" name="csrf_token" value="{escaped_csrf}">'
        '<button type="submit">Sign out</button>'
        "</form>"
    )
    doc = (
        "<!DOCTYPE html>"
        '<html lang="en">'
        "<head>"
        '<meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{html.escape(APP_NAME)} — Admin</title>"
        f"<script>{PREPAINT_THEME_SCRIPT}</script>"
        "</head>"
        f"<body><main>{body}</main></body>"
        "</html>"
    )
    return HTMLResponse(content=doc, status_code=status_code)


def _render_admin(
    request: Request,
    context: dict[str, Any],
    *,
    status_code: int = status.HTTP_200_OK,
    headers: dict[str, str] | None = None,
) -> Response:
    templates = get_templates(request)
    try:
        response: Response = templates.TemplateResponse(
            request=request,
            name="admin.html",
            context=context,
            status_code=status_code,
        )
    except TemplateNotFound:
        response = _admin_fallback_html(context, status_code=status_code)
    if headers:
        for key, value in headers.items():
            response.headers[key] = value
    return response


def _render_admin_with_error(
    request: Request,
    user: Any,
    csrf_token: str,
    error: str,
    *,
    status_code: int,
    headers: dict[str, str] | None = None,
) -> Response:
    db = get_db(request)
    settings = get_settings(request)
    with db.read_conn() as conn:
        ctx = _load_admin_context(conn, user, csrf_token, settings, error=error)
    return _render_admin(request, ctx, status_code=status_code, headers=headers)


async def _verify_admin_reauth(
    request: Request,
    user: Any,
    csrf_token: str,
    current_password: str,
) -> Response | None:
    """Verify current admin password with committed fixed-window rate limiting.

    Returns an error ``Response`` (429 or 403) on failure, or ``None`` on success.
    """
    db = get_db(request)
    client_ip = get_client_ip(request)
    bucket = _admin_reauth_bucket(user.id, client_ip)

    with db.read_conn() as conn:
        pre_rl = check_rate_limit(
            conn,
            bucket,
            _ADMIN_REAUTH_LIMIT,
            _ADMIN_REAUTH_WINDOW_SEC,
            consume=False,
        )
        if not pre_rl.allowed:
            return _render_admin_with_error(
                request,
                user,
                csrf_token,
                "Too many failed password confirmation attempts. Please try again later.",
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                headers={"Retry-After": str(pre_rl.retry_after_sec)},
            )
        row = conn.execute(
            "SELECT password_hash FROM users WHERE id = ?",
            (user.id,),
        ).fetchone()

    password_ok = row is not None and verify_password(str(row["password_hash"]), current_password)
    if not password_ok:
        async with db.write_tx() as conn:
            rl = check_rate_limit(
                conn,
                bucket,
                _ADMIN_REAUTH_LIMIT,
                _ADMIN_REAUTH_WINDOW_SEC,
                consume=True,
            )
            _record_audit(
                conn,
                actor_user_id=user.id,
                event_type="admin_reauth_failed",
                target_ref=user.username,
                client_ip=client_ip,
            )
        if not rl.allowed:
            return _render_admin_with_error(
                request,
                user,
                csrf_token,
                "Too many failed password confirmation attempts. Please try again later.",
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                headers={"Retry-After": str(rl.retry_after_sec)},
            )
        return _render_admin_with_error(
            request,
            user,
            csrf_token,
            "Current password is incorrect.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    async with db.write_tx() as conn:
        reset_rate_limit(conn, bucket)
    return None


@router.get("/admin")
async def get_admin(
    request: Request,
    notice: str | None = None,
) -> Response:
    auth_ctx, denied = await _require_admin_page(request)
    if denied is not None or auth_ctx is None:
        return denied  # type: ignore[return-value]
    session, user = auth_ctx

    db = get_db(request)
    settings = get_settings(request)
    notice_text = _NOTICE_MESSAGES.get(notice) if notice else None

    with db.read_conn() as conn:
        ctx = _load_admin_context(
            conn,
            user,
            session.csrf_token,
            settings,
            notice=notice_text,
        )
    return _render_admin(request, ctx, status_code=status.HTTP_200_OK)


@router.post("/admin/password")
async def post_admin_password(
    request: Request,
    csrf_token: str = Form(default=""),
    current_password: str = Form(default=""),
    new_password: str = Form(default=""),
    new_password_confirm: str = Form(default=""),
) -> Response:
    auth_ctx, denied = await _require_admin_page(request)
    if denied is not None or auth_ctx is None:
        return denied  # type: ignore[return-value]
    session, user = auth_ctx

    if not verify_csrf_token(session.csrf_token, csrf_token):
        return _simple_error_page("Forbidden", "Invalid or missing security token.", status.HTTP_403_FORBIDDEN)

    reauth_err = await _verify_admin_reauth(request, user, session.csrf_token, current_password)
    if reauth_err is not None:
        return reauth_err

    if len(new_password) < _MIN_PASSWORD_LEN:
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            f"New password must be at least {_MIN_PASSWORD_LEN} characters long.",
            status_code=422,
        )
    if not constant_time_eq(new_password, new_password_confirm):
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            "New passwords do not match.",
            status_code=422,
        )

    db = get_db(request)
    client_ip = get_client_ip(request)
    new_hash = hash_password(new_password)

    async with db.write_tx() as conn:
        conn.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
            (new_hash, _format_utc_iso(_utc_now()), user.id),
        )
        revoke_other_user_sessions(conn, user_id=user.id, keep_session_id=session.id)
        _record_audit(
            conn,
            actor_user_id=user.id,
            event_type="password_changed",
            target_ref=user.username,
            client_ip=client_ip,
        )

    return RedirectResponse(url="/admin?notice=password_updated", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/admin/mfa/init")
async def post_admin_mfa_init(
    request: Request,
    csrf_token: str = Form(default=""),
    current_password: str = Form(default=""),
) -> Response:
    auth_ctx, denied = await _require_admin_page(request)
    if denied is not None or auth_ctx is None:
        return denied  # type: ignore[return-value]
    session, user = auth_ctx

    if not verify_csrf_token(session.csrf_token, csrf_token):
        return _simple_error_page("Forbidden", "Invalid or missing security token.", status.HTTP_403_FORBIDDEN)

    reauth_err = await _verify_admin_reauth(request, user, session.csrf_token, current_password)
    if reauth_err is not None:
        return reauth_err

    db = get_db(request)
    settings = get_settings(request)
    client_ip = get_client_ip(request)

    totp_secret = generate_totp_secret()
    totp_secret_enc = encrypt_secret(totp_secret, settings.secret_key, purpose="totp")
    recovery_codes = generate_recovery_codes(10)

    mfa_already_enabled = False
    async with db.write_tx() as conn:
        user_row = conn.execute(
            "SELECT mfa_enabled FROM users WHERE id = ?",
            (user.id,),
        ).fetchone()
        if user_row is not None and int(user_row["mfa_enabled"]) == 1:
            mfa_already_enabled = True
        else:
            conn.execute(
                """
                UPDATE users
                SET totp_secret_enc = ?, mfa_enabled = 0, last_used_totp_step = NULL, updated_at = ?
                WHERE id = ?
                """,
                (totp_secret_enc, _format_utc_iso(_utc_now()), user.id),
            )
            store_recovery_codes(conn, user.id, recovery_codes, settings.secret_key)
            _record_audit(
                conn,
                actor_user_id=user.id,
                event_type="mfa_init",
                target_ref=user.username,
                client_ip=client_ip,
            )
            ctx = _load_admin_context(
                conn,
                user,
                session.csrf_token,
                settings,
                notice="Authenticator setup started. Confirm a 6-digit code and save your recovery codes to enable MFA.",
                recovery_codes=recovery_codes,
                pending_mfa_secret=totp_secret,
                pending_otpauth_uri=None,
            )
            ctx["pending_otpauth_uri"] = build_totp_uri(
                totp_secret,
                user.username,
                issuer=ctx["instance_settings"]["instance_name"],
            )

    if mfa_already_enabled:
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            "Two-factor authentication is already enabled. Disable it explicitly before re-initializing.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    return _render_admin(request, ctx, status_code=status.HTTP_200_OK)


@router.post("/admin/mfa/confirm")
async def post_admin_mfa_confirm(
    request: Request,
    csrf_token: str = Form(default=""),
    current_password: str = Form(default=""),
    totp_code: str = Form(default=""),
    saved_confirmation: str = Form(default=""),
) -> Response:
    auth_ctx, denied = await _require_admin_page(request)
    if denied is not None or auth_ctx is None:
        return denied  # type: ignore[return-value]
    session, user = auth_ctx

    if not verify_csrf_token(session.csrf_token, csrf_token):
        return _simple_error_page("Forbidden", "Invalid or missing security token.", status.HTTP_403_FORBIDDEN)

    reauth_err = await _verify_admin_reauth(request, user, session.csrf_token, current_password)
    if reauth_err is not None:
        return reauth_err

    if saved_confirmation.strip().lower() not in _TRUTHY_CONFIRM:
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            "Please confirm that you have saved your recovery codes before enabling two-factor authentication.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    db = get_db(request)
    settings = get_settings(request)
    client_ip = get_client_ip(request)

    with db.read_conn() as conn:
        row = conn.execute(
            "SELECT is_active, mfa_enabled, totp_secret_enc, last_used_totp_step FROM users WHERE id = ?",
            (user.id,),
        ).fetchone()

    if row is None or int(row["is_active"]) != 1:
        return _simple_error_page(
            "Forbidden",
            "Administrator access required.",
            status.HTTP_403_FORBIDDEN,
        )
    if int(row["mfa_enabled"]) == 1:
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            "Two-factor authentication is already enabled. Disable it explicitly before re-initializing.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    if not row["totp_secret_enc"]:
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            "Two-factor setup has not been started yet.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    try:
        totp_secret = decrypt_secret(
            str(row["totp_secret_enc"]),
            settings.secret_key,
            purpose="totp",
        )
    except DecryptionError:
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            "Stored authenticator secret could not be verified. Please restart setup.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    last_step = int(row["last_used_totp_step"]) if row["last_used_totp_step"] is not None else None
    matched_step = verify_totp_code(totp_secret, totp_code, last_step)
    if matched_step is None:
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            "Invalid or already-used verification code.",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    outcome = "invalid_code"
    async with db.write_tx() as conn:
        tx_row = conn.execute(
            "SELECT is_active, mfa_enabled FROM users WHERE id = ?",
            (user.id,),
        ).fetchone()
        if tx_row is None or int(tx_row["is_active"]) != 1:
            outcome = "forbidden"
        elif int(tx_row["mfa_enabled"]) == 1:
            outcome = "already_enabled"
        else:
            cur = conn.execute(
                """
                UPDATE users
                SET mfa_enabled = 1, last_used_totp_step = ?, updated_at = ?
                WHERE id = ?
                  AND mfa_enabled = 0
                  AND is_active = 1
                  AND totp_secret_enc IS NOT NULL
                  AND (last_used_totp_step IS NULL OR last_used_totp_step < ?)
                """,
                (matched_step, _format_utc_iso(_utc_now()), user.id, matched_step),
            )
            if cur.rowcount == 1:
                outcome = "ok"
                revoke_other_user_sessions(conn, user_id=user.id, keep_session_id=session.id)
                _record_audit(
                    conn,
                    actor_user_id=user.id,
                    event_type="mfa_enabled",
                    target_ref=user.username,
                    client_ip=client_ip,
                )
            else:
                recheck = conn.execute(
                    "SELECT is_active, mfa_enabled FROM users WHERE id = ?",
                    (user.id,),
                ).fetchone()
                if recheck is None or int(recheck["is_active"]) != 1:
                    outcome = "forbidden"
                elif int(recheck["mfa_enabled"]) == 1:
                    outcome = "already_enabled"

    if outcome == "forbidden":
        return _simple_error_page(
            "Forbidden",
            "Administrator access required.",
            status.HTTP_403_FORBIDDEN,
        )
    if outcome == "already_enabled":
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            "Two-factor authentication is already enabled. Disable it explicitly before re-initializing.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    if outcome != "ok":
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            "Invalid or already-used verification code.",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    return RedirectResponse(url="/admin?notice=mfa_enabled", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/admin/mfa/regenerate")
async def post_admin_mfa_regenerate(
    request: Request,
    csrf_token: str = Form(default=""),
    current_password: str = Form(default=""),
) -> Response:
    auth_ctx, denied = await _require_admin_page(request)
    if denied is not None or auth_ctx is None:
        return denied  # type: ignore[return-value]
    session, user = auth_ctx

    if not verify_csrf_token(session.csrf_token, csrf_token):
        return _simple_error_page("Forbidden", "Invalid or missing security token.", status.HTTP_403_FORBIDDEN)

    reauth_err = await _verify_admin_reauth(request, user, session.csrf_token, current_password)
    if reauth_err is not None:
        return reauth_err

    db = get_db(request)
    settings = get_settings(request)
    client_ip = get_client_ip(request)
    recovery_codes = generate_recovery_codes(10)
    mfa_disabled = False

    async with db.write_tx() as conn:
        row = conn.execute("SELECT mfa_enabled FROM users WHERE id = ?", (user.id,)).fetchone()
        if row is None or int(row["mfa_enabled"]) != 1:
            mfa_disabled = True
        else:
            store_recovery_codes(conn, user.id, recovery_codes, settings.secret_key)
            _record_audit(
                conn,
                actor_user_id=user.id,
                event_type="mfa_recovery_regenerated",
                target_ref=user.username,
                client_ip=client_ip,
            )
            ctx = _load_admin_context(
                conn,
                user,
                session.csrf_token,
                settings,
                notice="Generated 10 new recovery codes. All previous recovery codes are now invalid.",
                recovery_codes=recovery_codes,
            )

    if mfa_disabled:
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            "Enable two-factor authentication before regenerating recovery codes.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    return _render_admin(request, ctx, status_code=status.HTTP_200_OK)


@router.post("/admin/mfa/disable")
async def post_admin_mfa_disable(
    request: Request,
    csrf_token: str = Form(default=""),
    current_password: str = Form(default=""),
) -> Response:
    auth_ctx, denied = await _require_admin_page(request)
    if denied is not None or auth_ctx is None:
        return denied  # type: ignore[return-value]
    session, user = auth_ctx

    if not verify_csrf_token(session.csrf_token, csrf_token):
        return _simple_error_page("Forbidden", "Invalid or missing security token.", status.HTTP_403_FORBIDDEN)

    reauth_err = await _verify_admin_reauth(request, user, session.csrf_token, current_password)
    if reauth_err is not None:
        return reauth_err

    db = get_db(request)
    client_ip = get_client_ip(request)

    async with db.write_tx() as conn:
        conn.execute(
            """
            UPDATE users
            SET mfa_enabled = 0, totp_secret_enc = NULL, last_used_totp_step = NULL, updated_at = ?
            WHERE id = ?
            """,
            (_format_utc_iso(_utc_now()), user.id),
        )
        conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user.id,))
        revoke_other_user_sessions(conn, user_id=user.id, keep_session_id=session.id)
        _record_audit(
            conn,
            actor_user_id=user.id,
            event_type="mfa_disabled",
            target_ref=user.username,
            client_ip=client_ip,
        )

    return RedirectResponse(url="/admin?notice=mfa_disabled", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/admin/keys")
async def post_admin_create_key(
    request: Request,
    csrf_token: str = Form(default=""),
    current_password: str = Form(default=""),
    label: str = Form(default=""),
    machine_scope: str = Form(default=""),
) -> Response:
    auth_ctx, denied = await _require_admin_page(request)
    if denied is not None or auth_ctx is None:
        return denied  # type: ignore[return-value]
    session, user = auth_ctx

    if not verify_csrf_token(session.csrf_token, csrf_token):
        return _simple_error_page("Forbidden", "Invalid or missing security token.", status.HTTP_403_FORBIDDEN)

    reauth_err = await _verify_admin_reauth(request, user, session.csrf_token, current_password)
    if reauth_err is not None:
        return reauth_err

    label_clean = label.strip()
    if not (1 <= len(label_clean) <= _MAX_LABEL_LEN):
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            f"Key label must be between 1 and {_MAX_LABEL_LEN} characters.",
            status_code=422,
        )

    scope_clean = machine_scope.strip() or None
    if scope_clean is not None and len(scope_clean) > _MAX_SCOPE_LEN:
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            f"Machine scope must be at most {_MAX_SCOPE_LEN} characters.",
            status_code=422,
        )

    db = get_db(request)
    settings = get_settings(request)
    client_ip = get_client_ip(request)

    key_prefix, raw_key = generate_host_api_key()
    key_hash = hash_host_api_key(raw_key, settings.secret_key)
    now_iso = _format_utc_iso(_utc_now())

    async with db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO host_api_keys (
                label, key_prefix, key_hash, machine_scope, created_by, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (label_clean, key_prefix, key_hash, scope_clean, user.id, now_iso),
        )
        _record_audit(
            conn,
            actor_user_id=user.id,
            event_type="host_api_key_created",
            target_ref=f"prefix:{key_prefix}",
            client_ip=client_ip,
        )
        ctx = _load_admin_context(
            conn,
            user,
            session.csrf_token,
            settings,
            notice="Host API key created. Copy it now because it will not be shown again.",
            new_api_key=raw_key,
        )

    return _render_admin(request, ctx, status_code=status.HTTP_200_OK)


@router.post("/admin/keys/{key_id}/revoke")
async def post_admin_revoke_key(
    request: Request,
    key_id: int,
    csrf_token: str = Form(default=""),
    current_password: str = Form(default=""),
) -> Response:
    auth_ctx, denied = await _require_admin_page(request)
    if denied is not None or auth_ctx is None:
        return denied  # type: ignore[return-value]
    session, user = auth_ctx

    if not verify_csrf_token(session.csrf_token, csrf_token):
        return _simple_error_page("Forbidden", "Invalid or missing security token.", status.HTTP_403_FORBIDDEN)

    reauth_err = await _verify_admin_reauth(request, user, session.csrf_token, current_password)
    if reauth_err is not None:
        return reauth_err

    db = get_db(request)
    client_ip = get_client_ip(request)
    now_iso = _format_utc_iso(_utc_now())
    missing = False

    async with db.write_tx() as conn:
        row = conn.execute("SELECT id FROM host_api_keys WHERE id = ?", (key_id,)).fetchone()
        if row is None:
            missing = True
        else:
            conn.execute(
                "UPDATE host_api_keys SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?",
                (now_iso, key_id),
            )
            _record_audit(
                conn,
                actor_user_id=user.id,
                event_type="host_api_key_revoked",
                target_ref=f"key:{key_id}",
                client_ip=client_ip,
            )

    if missing:
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            "Host API key not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    return RedirectResponse(url="/admin?notice=key_revoked", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/admin/webhooks")
async def post_admin_create_webhook(
    request: Request,
    csrf_token: str = Form(default=""),
    label: str = Form(default=""),
    webhook_url: str = Form(default=""),
    signing_secret: str = Form(default=""),
) -> Response:
    auth_ctx, denied = await _require_admin_page(request)
    if denied is not None or auth_ctx is None:
        return denied  # type: ignore[return-value]
    session, user = auth_ctx

    if not verify_csrf_token(session.csrf_token, csrf_token):
        return _simple_error_page("Forbidden", "Invalid or missing security token.", status.HTTP_403_FORBIDDEN)

    label_clean = label.strip()
    if not (1 <= len(label_clean) <= _MAX_LABEL_LEN):
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            f"Webhook label must be between 1 and {_MAX_LABEL_LEN} characters.",
            status_code=422,
        )

    settings = get_settings(request)
    url_clean = webhook_url.strip()
    try:
        await validate_and_pin_url(
            url_clean,
            allow_private_webhooks=settings.allow_private_webhooks,
        )
    except WebhookBlockedError as exc:
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            str(exc),
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    url_enc = encrypt_secret(url_clean, settings.secret_key, purpose="webhook")
    url_masked = mask_webhook_url(url_clean)
    secret_clean = signing_secret.strip()
    signing_secret_enc = (
        encrypt_secret(secret_clean, settings.secret_key, purpose="webhook_sig")
        if secret_clean
        else None
    )

    db = get_db(request)
    client_ip = get_client_ip(request)
    now_iso = _format_utc_iso(_utc_now())

    async with db.write_tx() as conn:
        cur = conn.execute(
            """
            INSERT INTO alert_webhooks (
                label, url_enc, url_masked, signing_secret_enc, is_enabled, created_at
            )
            VALUES (?, ?, ?, ?, 1, ?)
            """,
            (label_clean, url_enc, url_masked, signing_secret_enc, now_iso),
        )
        _record_audit(
            conn,
            actor_user_id=user.id,
            event_type="webhook_created",
            target_ref=f"webhook:{int(cur.lastrowid)}",
            client_ip=client_ip,
        )

    return RedirectResponse(url="/admin?notice=webhook_saved", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/admin/webhooks/{webhook_id}/test")
async def post_admin_test_webhook(
    request: Request,
    webhook_id: int,
    csrf_token: str = Form(default=""),
) -> Response:
    auth_ctx, denied = await _require_admin_page(request)
    if denied is not None or auth_ctx is None:
        return denied  # type: ignore[return-value]
    session, user = auth_ctx

    if not verify_csrf_token(session.csrf_token, csrf_token):
        return _simple_error_page("Forbidden", "Invalid or missing security token.", status.HTTP_403_FORBIDDEN)

    db = get_db(request)
    settings = get_settings(request)
    client_ip = get_client_ip(request)

    with db.read_conn() as conn:
        row = conn.execute(
            """
            SELECT id, label, url_enc, signing_secret_enc
            FROM alert_webhooks
            WHERE id = ?
            """,
            (webhook_id,),
        ).fetchone()
        settings_row = conn.execute(
            "SELECT instance_name FROM instance_settings WHERE id = 1"
        ).fetchone()

    if row is None:
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            "Webhook not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    instance_name = str(settings_row["instance_name"]) if settings_row is not None else APP_NAME
    try:
        destination_url = decrypt_secret(
            str(row["url_enc"]),
            settings.secret_key,
            purpose="webhook",
        )
        signing_secret: str | None = None
        if row["signing_secret_enc"]:
            signing_secret = decrypt_secret(
                str(row["signing_secret_enc"]),
                settings.secret_key,
                purpose="webhook_sig",
            )
    except DecryptionError:
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            "Stored webhook destination could not be decrypted.",
            status_code=status.HTTP_502_BAD_GATEWAY,
        )

    payload = {
        "event": "asof_monitor.test_alert",
        "instance_name": instance_name,
        "sent_at": _format_utc_iso(_utc_now()),
        "message": "Test alert triggered from ASOF Monitor admin settings.",
    }

    try:
        delivery = await deliver_webhook(
            destination_url,
            payload,
            allow_private_webhooks=settings.allow_private_webhooks,
            signing_secret=signing_secret,
        )
    except WebhookBlockedError as exc:
        async with db.write_tx() as conn:
            conn.execute(
                "UPDATE alert_webhooks SET last_test_status = 0, last_test_at = ? WHERE id = ?",
                (_format_utc_iso(_utc_now()), webhook_id),
            )
            _record_audit(
                conn,
                actor_user_id=user.id,
                event_type="webhook_test_blocked",
                target_ref=f"webhook:{webhook_id}",
                client_ip=client_ip,
            )
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            str(exc),
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    except WebhookDeliveryError as exc:
        async with db.write_tx() as conn:
            conn.execute(
                "UPDATE alert_webhooks SET last_test_status = 0, last_test_at = ? WHERE id = ?",
                (_format_utc_iso(_utc_now()), webhook_id),
            )
            _record_audit(
                conn,
                actor_user_id=user.id,
                event_type="webhook_test_failed",
                target_ref=f"webhook:{webhook_id}",
                client_ip=client_ip,
            )
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            str(exc),
            status_code=status.HTTP_502_BAD_GATEWAY,
        )

    async with db.write_tx() as conn:
        conn.execute(
            "UPDATE alert_webhooks SET last_test_status = ?, last_test_at = ? WHERE id = ?",
            (delivery.status_code, _format_utc_iso(_utc_now()), webhook_id),
        )
        _record_audit(
            conn,
            actor_user_id=user.id,
            event_type="webhook_tested",
            target_ref=f"webhook:{webhook_id}:status={delivery.status_code}",
            client_ip=client_ip,
        )

    if delivery.ok:
        return RedirectResponse(url="/admin?notice=webhook_tested", status_code=status.HTTP_303_SEE_OTHER)

    return _render_admin_with_error(
        request,
        user,
        session.csrf_token,
        f"Webhook returned HTTP {delivery.status_code}.",
        status_code=status.HTTP_400_BAD_REQUEST,
    )


@router.post("/admin/webhooks/{webhook_id}/delete")
async def post_admin_delete_webhook(
    request: Request,
    webhook_id: int,
    csrf_token: str = Form(default=""),
) -> Response:
    auth_ctx, denied = await _require_admin_page(request)
    if denied is not None or auth_ctx is None:
        return denied  # type: ignore[return-value]
    session, user = auth_ctx

    if not verify_csrf_token(session.csrf_token, csrf_token):
        return _simple_error_page("Forbidden", "Invalid or missing security token.", status.HTTP_403_FORBIDDEN)

    db = get_db(request)
    client_ip = get_client_ip(request)
    missing = False

    async with db.write_tx() as conn:
        cur = conn.execute("DELETE FROM alert_webhooks WHERE id = ?", (webhook_id,))
        if cur.rowcount == 0:
            missing = True
        else:
            _record_audit(
                conn,
                actor_user_id=user.id,
                event_type="webhook_deleted",
                target_ref=f"webhook:{webhook_id}",
                client_ip=client_ip,
            )

    if missing:
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            "Webhook not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    return RedirectResponse(url="/admin?notice=webhook_deleted", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/admin/settings")
async def post_admin_update_settings(
    request: Request,
    csrf_token: str = Form(default=""),
    instance_name: str = Form(default=""),
    display_timezone: str = Form(default=""),
    default_first_run_buffer_hrs: str = Form(default="24"),
    default_mute_hours: str = Form(default="8"),
) -> Response:
    auth_ctx, denied = await _require_admin_page(request)
    if denied is not None or auth_ctx is None:
        return denied  # type: ignore[return-value]
    session, user = auth_ctx

    if not verify_csrf_token(session.csrf_token, csrf_token):
        return _simple_error_page("Forbidden", "Invalid or missing security token.", status.HTTP_403_FORBIDDEN)

    name_clean = instance_name.strip()
    if not (1 <= len(name_clean) <= _MAX_LABEL_LEN):
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            f"Instance name must be between 1 and {_MAX_LABEL_LEN} characters.",
            status_code=422,
        )

    tz_clean = display_timezone.strip()
    if not tz_clean:
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            "Display timezone is required.",
            status_code=422,
        )
    try:
        zoneinfo.ZoneInfo(tz_clean)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            f"Invalid IANA timezone: {tz_clean}",
            status_code=422,
        )

    try:
        buffer_hrs = int(default_first_run_buffer_hrs.strip())
        mute_hrs = int(default_mute_hours.strip())
    except ValueError:
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            "Default buffer hours and mute hours must be valid integers.",
            status_code=422,
        )

    if not (0 <= buffer_hrs <= _MAX_FIRST_RUN_BUFFER_HRS):
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            f"Default first-run buffer hours must be between 0 and {_MAX_FIRST_RUN_BUFFER_HRS}.",
            status_code=422,
        )
    if not (1 <= mute_hrs <= _MAX_MUTE_HOURS):
        return _render_admin_with_error(
            request,
            user,
            session.csrf_token,
            f"Default mute hours must be between 1 and {_MAX_MUTE_HOURS}.",
            status_code=422,
        )

    db = get_db(request)
    client_ip = get_client_ip(request)
    now_iso = _format_utc_iso(_utc_now())

    async with db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO instance_settings (
                id, instance_name, display_timezone,
                default_first_run_buffer_hrs, default_mute_hours, updated_at
            )
            VALUES (1, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                instance_name = excluded.instance_name,
                display_timezone = excluded.display_timezone,
                default_first_run_buffer_hrs = excluded.default_first_run_buffer_hrs,
                default_mute_hours = excluded.default_mute_hours,
                updated_at = excluded.updated_at
            """,
            (name_clean, tz_clean, buffer_hrs, mute_hrs, now_iso),
        )
        _record_audit(
            conn,
            actor_user_id=user.id,
            event_type="settings_updated",
            target_ref=f"tz={tz_clean}",
            client_ip=client_ip,
        )

    return RedirectResponse(url="/admin?notice=settings_saved", status_code=status.HTTP_303_SEE_OTHER)
