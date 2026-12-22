"""Authentication, first-run setup, MFA, recovery code, and logout routes."""

from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Form, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from jinja2 import TemplateNotFound

from asof_monitor.main import (
    APP_NAME,
    PREPAINT_THEME_SCRIPT,
    clear_session_cookie,
    get_client_ip,
    get_current_session_and_user,
    get_db,
    get_settings,
    get_templates,
    has_any_user,
    is_secure_cookie,
    set_session_cookie,
)
from asof_monitor.security import (
    AUTHENTICATED_ABS_TTL,
    MFA_MAX_ATTEMPTS,
    PENDING_MFA_TTL,
    SESSION_COOKIE_NAME,
    DecryptionError,
    check_rate_limit,
    clear_pending_mfa_failures,
    constant_time_eq,
    consume_recovery_code,
    create_session,
    decrypt_secret,
    generate_csrf_token,
    get_session,
    hash_password,
    hash_session_token,
    needs_rehash,
    record_pending_mfa_failure,
    reset_rate_limit,
    revoke_session,
    rotate_session,
    verify_csrf_token,
    verify_dummy_password,
    verify_password,
    verify_totp_code,
)

router = APIRouter(tags=["auth"])

PREAUTH_CSRF_COOKIE_NAME = "asof_preauth_csrf"
_PREAUTH_CSRF_MAX_AGE = 3600
_PREAUTH_CSRF_RE = re.compile(r"^[0-9a-f]{64}$")

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")
_MIN_PASSWORD_LEN = 12

_LOGIN_IP_LIMIT = 10
_LOGIN_IP_WINDOW_SEC = 900
_MFA_STEP2_IP_LIMIT = 10
_MFA_STEP2_IP_WINDOW_SEC = 300

_GENERIC_LOGIN_ERROR = "Invalid username or password."
_GENERIC_MFA_ERROR = "Invalid verification code."
_MFA_LOCKED_ERROR = "Too many invalid verification codes. Please sign in again."
_RATE_LIMITED_ERROR = "Too many attempts. Please try again later."
_BAD_CSRF_ERROR = "Invalid or missing security token. Please refresh and try again."
_ALREADY_PROVISIONED_ERROR = "Instance already provisioned."


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _get_or_create_preauth_csrf(request: Request) -> tuple[str, bool]:
    """Return ``(token, should_set_cookie)`` for pre-authentication forms."""
    existing = request.cookies.get(PREAUTH_CSRF_COOKIE_NAME, "")
    if _PREAUTH_CSRF_RE.fullmatch(existing):
        return existing, False
    return generate_csrf_token(), True


def _set_preauth_csrf_cookie(response: Response, token: str, secure: bool) -> None:
    response.set_cookie(
        key=PREAUTH_CSRF_COOKIE_NAME,
        value=token,
        max_age=_PREAUTH_CSRF_MAX_AGE,
        httponly=True,
        samesite="lax",
        path="/",
        secure=secure,
    )


def _clear_preauth_csrf_cookie(response: Response, secure: bool) -> None:
    response.delete_cookie(
        key=PREAUTH_CSRF_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=secure,
    )


def _verify_preauth_csrf(request: Request, provided: str) -> bool:
    cookie_token = request.cookies.get(PREAUTH_CSRF_COOKIE_NAME, "")
    if not _PREAUTH_CSRF_RE.fullmatch(cookie_token):
        return False
    return verify_csrf_token(cookie_token, provided)


def _login_ip_bucket(client_ip: str) -> str:
    return f"login_ip:{client_ip}"


def _mfa_step2_ip_bucket(client_ip: str) -> str:
    return f"mfa_step2_ip:{client_ip}"


def _fallback_html(
    *,
    template_name: str,
    context: dict[str, Any],
    status_code: int,
) -> HTMLResponse:
    error = context.get("error")
    csrf_token = str(context.get("csrf_token", ""))
    username = str(context.get("username", ""))
    step = str(context.get("step", "password"))
    mode = str(context.get("mode", "totp"))

    escaped_csrf = html.escape(csrf_token, quote=True)
    escaped_username = html.escape(username, quote=True)
    error_html = (
        f'<p role="alert">{html.escape(str(error), quote=True)}</p>' if error else ""
    )

    if template_name == "setup.html":
        title = f"{APP_NAME} — Setup"
        body = (
            "<h1>Initial Administrator Setup</h1>"
            f"{error_html}"
            '<form method="post" action="/setup">'
            f'<input type="hidden" name="csrf_token" value="{escaped_csrf}">'
            '<label for="username">Username</label>'
            f'<input id="username" name="username" type="text" value="{escaped_username}" required>'
            '<label for="password">Password</label>'
            '<input id="password" name="password" type="password" required>'
            '<label for="password_confirm">Confirm Password</label>'
            '<input id="password_confirm" name="password_confirm" type="password" required>'
            '<button type="submit">Create Administrator</button>'
            "</form>"
        )
    elif step == "mfa" and mode == "recovery":
        title = f"{APP_NAME} — Recovery Code"
        body = (
            "<h1>Use Recovery Code</h1>"
            f"{error_html}"
            '<form method="post" action="/login/recovery">'
            f'<input type="hidden" name="csrf_token" value="{escaped_csrf}">'
            '<label for="recovery_code">Recovery Code</label>'
            '<input id="recovery_code" name="recovery_code" type="text" required>'
            '<button type="submit">Verify Recovery Code</button>'
            "</form>"
            '<p><a href="/login/mfa">Use authenticator code instead</a></p>'
        )
    elif step == "mfa":
        title = f"{APP_NAME} — Verification"
        body = (
            "<h1>Two-Factor Verification</h1>"
            f"{error_html}"
            '<form method="post" action="/login/mfa">'
            f'<input type="hidden" name="csrf_token" value="{escaped_csrf}">'
            '<label for="code">6-digit code</label>'
            '<input id="code" name="code" type="text" inputmode="numeric" required>'
            '<button type="submit">Verify</button>'
            "</form>"
            '<p><a href="/login/recovery">Use a recovery code</a></p>'
        )
    else:
        title = f"{APP_NAME} — Sign In"
        body = (
            "<h1>Sign In</h1>"
            f"{error_html}"
            '<form method="post" action="/login">'
            f'<input type="hidden" name="csrf_token" value="{escaped_csrf}">'
            '<label for="username">Username</label>'
            f'<input id="username" name="username" type="text" value="{escaped_username}" required>'
            '<label for="password">Password</label>'
            '<input id="password" name="password" type="password" required>'
            '<button type="submit">Sign In</button>'
            "</form>"
        )

    doc = (
        "<!DOCTYPE html>"
        '<html lang="en">'
        "<head>"
        '<meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{html.escape(title, quote=True)}</title>"
        f"<script>{PREPAINT_THEME_SCRIPT}</script>"
        "</head>"
        f"<body><main>{body}</main></body>"
        "</html>"
    )
    return HTMLResponse(content=doc, status_code=status_code)


def _render_auth_template(
    request: Request,
    template_name: str,
    context: dict[str, Any],
    *,
    status_code: int = status.HTTP_200_OK,
    headers: dict[str, str] | None = None,
) -> Response:
    templates = get_templates(request)
    try:
        response: Response = templates.TemplateResponse(
            request=request,
            name=template_name,
            context=context,
            status_code=status_code,
        )
    except TemplateNotFound:
        response = _fallback_html(
            template_name=template_name,
            context=context,
            status_code=status_code,
        )
    if headers:
        for key, value in headers.items():
            response.headers[key] = value
    return response


def _record_audit(
    conn: Any,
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
        (actor_user_id, event_type, target_ref, client_ip or None, _utc_now_iso()),
    )


@router.get("/setup")
async def get_setup(request: Request) -> Response:
    db = get_db(request)
    if has_any_user(db):
        auth_ctx = await get_current_session_and_user(request, touch=False)
        if auth_ctx is not None and auth_ctx[0].auth_stage == "authenticated":
            return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)

    csrf_token, set_cookie = _get_or_create_preauth_csrf(request)
    response = _render_auth_template(
        request,
        "setup.html",
        {"csrf_token": csrf_token, "error": None, "username": ""},
        status_code=status.HTTP_200_OK,
    )
    if set_cookie:
        _set_preauth_csrf_cookie(response, csrf_token, is_secure_cookie(request))
    return response


@router.post("/setup")
async def post_setup(
    request: Request,
    username: str = Form(default=""),
    password: str = Form(default=""),
    password_confirm: str | None = Form(default=None),
    csrf_token: str = Form(default=""),
) -> Response:
    db = get_db(request)
    settings = get_settings(request)
    secure = is_secure_cookie(request)
    client_ip = get_client_ip(request)
    username_clean = username.strip()

    if has_any_user(db):
        return _render_auth_template(
            request,
            "setup.html",
            {"csrf_token": "", "error": _ALREADY_PROVISIONED_ERROR, "username": ""},
            status_code=status.HTTP_403_FORBIDDEN,
        )

    cookie_csrf, set_csrf = _get_or_create_preauth_csrf(request)
    if not _verify_preauth_csrf(request, csrf_token):
        response = _render_auth_template(
            request,
            "setup.html",
            {
                "csrf_token": cookie_csrf,
                "error": _BAD_CSRF_ERROR,
                "username": username_clean,
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )
        if set_csrf:
            _set_preauth_csrf_cookie(response, cookie_csrf, secure)
        return response

    validation_error: str | None = None
    if not _USERNAME_RE.fullmatch(username_clean):
        validation_error = (
            "Username must be 3 to 64 characters using letters, digits, '_', '.', or '-'."
        )
    elif len(password) < _MIN_PASSWORD_LEN:
        validation_error = f"Password must be at least {_MIN_PASSWORD_LEN} characters long."
    elif password_confirm is not None and not constant_time_eq(password, password_confirm):
        validation_error = "Passwords do not match."

    if validation_error is not None:
        return _render_auth_template(
            request,
            "setup.html",
            {
                "csrf_token": cookie_csrf,
                "error": validation_error,
                "username": username_clean,
            },
            status_code=422,
        )

    password_hash = hash_password(password)
    already_provisioned = False
    raw_token = ""

    async with db.write_tx() as conn:
        count_row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
        if count_row is not None and int(count_row["cnt"]) >= 1:
            already_provisioned = True
        else:
            now_iso = _utc_now_iso()
            cur = conn.execute(
                """
                INSERT INTO users (
                    username, password_hash, role_id, mfa_enabled,
                    is_active, created_at, updated_at
                )
                VALUES (?, ?, 'admin', 0, 1, ?, ?)
                """,
                (username_clean, password_hash, now_iso, now_iso),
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
            _record_audit(
                conn,
                actor_user_id=user_id,
                event_type="setup_completed",
                target_ref=username_clean,
                client_ip=client_ip,
            )
            raw_token, _session = create_session(
                conn,
                user_id=user_id,
                auth_stage="authenticated",
                client_ip=client_ip,
                secret_key=settings.secret_key,
            )

    if already_provisioned:
        return _render_auth_template(
            request,
            "setup.html",
            {"csrf_token": "", "error": _ALREADY_PROVISIONED_ERROR, "username": ""},
            status_code=status.HTTP_403_FORBIDDEN,
        )

    response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    set_session_cookie(
        response,
        raw_token,
        secure,
        int(AUTHENTICATED_ABS_TTL.total_seconds()),
    )
    _clear_preauth_csrf_cookie(response, secure)
    return response


@router.get("/login")
async def get_login(request: Request) -> Response:
    db = get_db(request)
    if not has_any_user(db):
        return RedirectResponse(url="/setup", status_code=status.HTTP_303_SEE_OTHER)

    auth_ctx = await get_current_session_and_user(request, touch=False)
    if auth_ctx is not None:
        session, _user = auth_ctx
        if session.auth_stage == "authenticated":
            return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
        return RedirectResponse(url="/login/mfa", status_code=status.HTTP_303_SEE_OTHER)

    csrf_token, set_cookie = _get_or_create_preauth_csrf(request)
    response = _render_auth_template(
        request,
        "login.html",
        {
            "step": "password",
            "mode": "password",
            "csrf_token": csrf_token,
            "error": None,
            "username": "",
        },
        status_code=status.HTTP_200_OK,
    )
    if set_cookie:
        _set_preauth_csrf_cookie(response, csrf_token, is_secure_cookie(request))
    return response


@router.post("/login")
async def post_login(
    request: Request,
    username: str = Form(default=""),
    password: str = Form(default=""),
    csrf_token: str = Form(default=""),
) -> Response:
    db = get_db(request)
    if not has_any_user(db):
        return RedirectResponse(url="/setup", status_code=status.HTTP_303_SEE_OTHER)

    settings = get_settings(request)
    secure = is_secure_cookie(request)
    client_ip = get_client_ip(request)
    username_clean = username.strip()

    cookie_csrf, set_csrf = _get_or_create_preauth_csrf(request)
    if not _verify_preauth_csrf(request, csrf_token):
        response = _render_auth_template(
            request,
            "login.html",
            {
                "step": "password",
                "mode": "password",
                "csrf_token": cookie_csrf,
                "error": _BAD_CSRF_ERROR,
                "username": username_clean,
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )
        if set_csrf:
            _set_preauth_csrf_cookie(response, cookie_csrf, secure)
        return response

    ip_bucket = _login_ip_bucket(client_ip)
    async with db.write_tx() as conn:
        rl = check_rate_limit(
            conn,
            ip_bucket,
            _LOGIN_IP_LIMIT,
            _LOGIN_IP_WINDOW_SEC,
            consume=True,
        )

    if not rl.allowed:
        return _render_auth_template(
            request,
            "login.html",
            {
                "step": "password",
                "mode": "password",
                "csrf_token": cookie_csrf,
                "error": _RATE_LIMITED_ERROR,
                "username": username_clean,
            },
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(rl.retry_after_sec)},
        )

    with db.read_conn() as conn:
        user_row = conn.execute(
            """
            SELECT id, username, password_hash, role_id, mfa_enabled, is_active
            FROM users
            WHERE username = ?
            """,
            (username_clean,),
        ).fetchone()

    if user_row is None or int(user_row["is_active"]) != 1:
        verify_dummy_password(password)
        auth_ok = False
    else:
        auth_ok = verify_password(str(user_row["password_hash"]), password)

    if not auth_ok:
        async with db.write_tx() as conn:
            _record_audit(
                conn,
                actor_user_id=int(user_row["id"]) if user_row is not None else None,
                event_type="login_failed",
                target_ref=username_clean[:64] or None,
                client_ip=client_ip,
            )
        return _render_auth_template(
            request,
            "login.html",
            {
                "step": "password",
                "mode": "password",
                "csrf_token": cookie_csrf,
                "error": _GENERIC_LOGIN_ERROR,
                "username": username_clean,
            },
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    user_id = int(user_row["id"])
    stored_hash = str(user_row["password_hash"])
    upgraded_hash = hash_password(password) if needs_rehash(stored_hash) else None
    old_raw_token = request.cookies.get(SESSION_COOKIE_NAME)

    user_unavailable = False
    raw_token = ""
    max_age = int(AUTHENTICATED_ABS_TTL.total_seconds())
    redirect_url = "/"

    async with db.write_tx() as conn:
        fresh_row = conn.execute(
            "SELECT id, username, mfa_enabled, is_active FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if fresh_row is None or int(fresh_row["is_active"]) != 1:
            user_unavailable = True
        else:
            reset_rate_limit(conn, ip_bucket)
            if upgraded_hash is not None:
                conn.execute(
                    "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
                    (upgraded_hash, _utc_now_iso(), user_id),
                )
            if old_raw_token:
                revoke_session(conn, hash_session_token(old_raw_token))

            if int(fresh_row["mfa_enabled"]) == 1:
                raw_token, _sess = create_session(
                    conn,
                    user_id=user_id,
                    auth_stage="pending_mfa",
                    client_ip=client_ip,
                    secret_key=settings.secret_key,
                )
                max_age = int(PENDING_MFA_TTL.total_seconds())
                redirect_url = "/login/mfa"
            else:
                raw_token, _sess = create_session(
                    conn,
                    user_id=user_id,
                    auth_stage="authenticated",
                    client_ip=client_ip,
                    secret_key=settings.secret_key,
                )
                _record_audit(
                    conn,
                    actor_user_id=user_id,
                    event_type="login_succeeded",
                    target_ref=str(fresh_row["username"]),
                    client_ip=client_ip,
                )
                max_age = int(AUTHENTICATED_ABS_TTL.total_seconds())
                redirect_url = "/"

    if user_unavailable:
        return _render_auth_template(
            request,
            "login.html",
            {
                "step": "password",
                "mode": "password",
                "csrf_token": cookie_csrf,
                "error": _GENERIC_LOGIN_ERROR,
                "username": username_clean,
            },
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    response = RedirectResponse(url=redirect_url, status_code=status.HTTP_303_SEE_OTHER)
    set_session_cookie(response, raw_token, secure, max_age)
    _clear_preauth_csrf_cookie(response, secure)
    return response


@router.get("/login/mfa")
async def get_login_mfa(request: Request) -> Response:
    auth_ctx = await get_current_session_and_user(request, touch=False)
    if auth_ctx is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    session, _user = auth_ctx
    if session.auth_stage == "authenticated":
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)

    return _render_auth_template(
        request,
        "login.html",
        {
            "step": "mfa",
            "mode": "totp",
            "csrf_token": session.csrf_token,
            "error": None,
        },
        status_code=status.HTTP_200_OK,
    )


@router.post("/login/mfa")
async def post_login_mfa(
    request: Request,
    code: str = Form(default=""),
    csrf_token: str = Form(default=""),
) -> Response:
    auth_ctx = await get_current_session_and_user(request, touch=False)
    if auth_ctx is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    session, _user = auth_ctx
    if session.auth_stage == "authenticated":
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)

    if not verify_csrf_token(session.csrf_token, csrf_token):
        return _render_auth_template(
            request,
            "login.html",
            {
                "step": "mfa",
                "mode": "totp",
                "csrf_token": session.csrf_token,
                "error": _BAD_CSRF_ERROR,
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )

    db = get_db(request)
    settings = get_settings(request)
    secure = is_secure_cookie(request)
    client_ip = get_client_ip(request)
    ip_bucket = _mfa_step2_ip_bucket(client_ip)
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)

    outcome = "invalid"
    retry_after = 0
    new_raw_token = ""

    async with db.write_tx() as conn:
        rl = check_rate_limit(
            conn,
            ip_bucket,
            _MFA_STEP2_IP_LIMIT,
            _MFA_STEP2_IP_WINDOW_SEC,
            consume=True,
        )
        if not rl.allowed:
            outcome = "ip_limited"
            retry_after = rl.retry_after_sec
        else:
            live_session = get_session(conn, raw_token)
            if live_session is None or live_session.auth_stage != "pending_mfa":
                outcome = "no_session"
            else:
                user_row = conn.execute(
                    """
                    SELECT id, username, totp_secret_enc, last_used_totp_step,
                           mfa_enabled, is_active
                    FROM users
                    WHERE id = ?
                    """,
                    (live_session.user_id,),
                ).fetchone()
                if (
                    user_row is None
                    or int(user_row["is_active"]) != 1
                    or int(user_row["mfa_enabled"]) != 1
                ):
                    revoke_session(conn, live_session.id)
                    outcome = "no_session"
                else:
                    fresh_user_id = int(user_row["id"])
                    fresh_username = str(user_row["username"])
                    matched_step: int | None = None
                    if user_row["totp_secret_enc"]:
                        try:
                            totp_secret = decrypt_secret(
                                str(user_row["totp_secret_enc"]),
                                settings.secret_key,
                                purpose="totp",
                            )
                        except DecryptionError:
                            matched_step = None
                        else:
                            last_step = (
                                int(user_row["last_used_totp_step"])
                                if user_row["last_used_totp_step"] is not None
                                else None
                            )
                            matched_step = verify_totp_code(totp_secret, code, last_step)

                    if matched_step is not None:
                        cur = conn.execute(
                            """
                            UPDATE users
                            SET last_used_totp_step = ?, updated_at = ?
                            WHERE id = ?
                              AND (last_used_totp_step IS NULL OR last_used_totp_step < ?)
                            """,
                            (matched_step, _utc_now_iso(), fresh_user_id, matched_step),
                        )
                        if cur.rowcount == 1:
                            reset_rate_limit(conn, ip_bucket)
                            clear_pending_mfa_failures(conn, live_session.id)
                            new_raw_token, _new_sess = rotate_session(
                                conn,
                                live_session.id,
                                user_id=fresh_user_id,
                                auth_stage="authenticated",
                                client_ip=client_ip,
                                secret_key=settings.secret_key,
                            )
                            _record_audit(
                                conn,
                                actor_user_id=fresh_user_id,
                                event_type="mfa_login_succeeded",
                                target_ref=fresh_username,
                                client_ip=client_ip,
                            )
                            outcome = "ok"
                        else:
                            matched_step = None

                    if outcome != "ok":
                        _attempts, revoked = record_pending_mfa_failure(
                            conn,
                            live_session.id,
                            max_attempts=MFA_MAX_ATTEMPTS,
                            window_sec=_MFA_STEP2_IP_WINDOW_SEC,
                        )
                        _record_audit(
                            conn,
                            actor_user_id=fresh_user_id,
                            event_type="mfa_login_failed",
                            target_ref=fresh_username,
                            client_ip=client_ip,
                        )
                        if revoked:
                            outcome = "revoked"
                            retry_after = _MFA_STEP2_IP_WINDOW_SEC
                        else:
                            outcome = "invalid"

    if outcome == "no_session":
        response = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        clear_session_cookie(response, secure)
        return response

    if outcome == "ip_limited":
        return _render_auth_template(
            request,
            "login.html",
            {
                "step": "mfa",
                "mode": "totp",
                "csrf_token": session.csrf_token,
                "error": _RATE_LIMITED_ERROR,
            },
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(retry_after)},
        )

    if outcome == "revoked":
        response = _render_auth_template(
            request,
            "login.html",
            {
                "step": "password",
                "mode": "password",
                "csrf_token": "",
                "error": _MFA_LOCKED_ERROR,
                "username": "",
            },
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(retry_after)},
        )
        clear_session_cookie(response, secure)
        return response

    if outcome == "ok":
        response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
        set_session_cookie(
            response,
            new_raw_token,
            secure,
            int(AUTHENTICATED_ABS_TTL.total_seconds()),
        )
        return response

    return _render_auth_template(
        request,
        "login.html",
        {
            "step": "mfa",
            "mode": "totp",
            "csrf_token": session.csrf_token,
            "error": _GENERIC_MFA_ERROR,
        },
        status_code=status.HTTP_401_UNAUTHORIZED,
    )


@router.get("/login/recovery")
async def get_login_recovery(request: Request) -> Response:
    auth_ctx = await get_current_session_and_user(request, touch=False)
    if auth_ctx is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    session, _user = auth_ctx
    if session.auth_stage == "authenticated":
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)

    return _render_auth_template(
        request,
        "login.html",
        {
            "step": "mfa",
            "mode": "recovery",
            "csrf_token": session.csrf_token,
            "error": None,
        },
        status_code=status.HTTP_200_OK,
    )


@router.post("/login/recovery")
async def post_login_recovery(
    request: Request,
    recovery_code: str = Form(default=""),
    csrf_token: str = Form(default=""),
) -> Response:
    auth_ctx = await get_current_session_and_user(request, touch=False)
    if auth_ctx is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    session, _user = auth_ctx
    if session.auth_stage == "authenticated":
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)

    if not verify_csrf_token(session.csrf_token, csrf_token):
        return _render_auth_template(
            request,
            "login.html",
            {
                "step": "mfa",
                "mode": "recovery",
                "csrf_token": session.csrf_token,
                "error": _BAD_CSRF_ERROR,
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )

    db = get_db(request)
    settings = get_settings(request)
    secure = is_secure_cookie(request)
    client_ip = get_client_ip(request)
    ip_bucket = _mfa_step2_ip_bucket(client_ip)
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)

    outcome = "invalid"
    retry_after = 0
    new_raw_token = ""

    async with db.write_tx() as conn:
        rl = check_rate_limit(
            conn,
            ip_bucket,
            _MFA_STEP2_IP_LIMIT,
            _MFA_STEP2_IP_WINDOW_SEC,
            consume=True,
        )
        if not rl.allowed:
            outcome = "ip_limited"
            retry_after = rl.retry_after_sec
        else:
            live_session = get_session(conn, raw_token)
            if live_session is None or live_session.auth_stage != "pending_mfa":
                outcome = "no_session"
            else:
                user_row = conn.execute(
                    """
                    SELECT id, username, mfa_enabled, is_active
                    FROM users
                    WHERE id = ?
                    """,
                    (live_session.user_id,),
                ).fetchone()
                if (
                    user_row is None
                    or int(user_row["is_active"]) != 1
                    or int(user_row["mfa_enabled"]) != 1
                ):
                    revoke_session(conn, live_session.id)
                    outcome = "no_session"
                else:
                    fresh_user_id = int(user_row["id"])
                    fresh_username = str(user_row["username"])
                    consumed = consume_recovery_code(
                        conn,
                        fresh_user_id,
                        recovery_code,
                        settings.secret_key,
                    )
                    if consumed:
                        reset_rate_limit(conn, ip_bucket)
                        clear_pending_mfa_failures(conn, live_session.id)
                        new_raw_token, _new_sess = rotate_session(
                            conn,
                            live_session.id,
                            user_id=fresh_user_id,
                            auth_stage="authenticated",
                            client_ip=client_ip,
                            secret_key=settings.secret_key,
                        )
                        _record_audit(
                            conn,
                            actor_user_id=fresh_user_id,
                            event_type="recovery_login_succeeded",
                            target_ref=fresh_username,
                            client_ip=client_ip,
                        )
                        outcome = "ok"
                    else:
                        _attempts, revoked = record_pending_mfa_failure(
                            conn,
                            live_session.id,
                            max_attempts=MFA_MAX_ATTEMPTS,
                            window_sec=_MFA_STEP2_IP_WINDOW_SEC,
                        )
                        _record_audit(
                            conn,
                            actor_user_id=fresh_user_id,
                            event_type="recovery_login_failed",
                            target_ref=fresh_username,
                            client_ip=client_ip,
                        )
                        if revoked:
                            outcome = "revoked"
                            retry_after = _MFA_STEP2_IP_WINDOW_SEC
                        else:
                            outcome = "invalid"

    if outcome == "no_session":
        response = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        clear_session_cookie(response, secure)
        return response

    if outcome == "ip_limited":
        return _render_auth_template(
            request,
            "login.html",
            {
                "step": "mfa",
                "mode": "recovery",
                "csrf_token": session.csrf_token,
                "error": _RATE_LIMITED_ERROR,
            },
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(retry_after)},
        )

    if outcome == "revoked":
        response = _render_auth_template(
            request,
            "login.html",
            {
                "step": "password",
                "mode": "password",
                "csrf_token": "",
                "error": _MFA_LOCKED_ERROR,
                "username": "",
            },
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(retry_after)},
        )
        clear_session_cookie(response, secure)
        return response

    if outcome == "ok":
        response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
        set_session_cookie(
            response,
            new_raw_token,
            secure,
            int(AUTHENTICATED_ABS_TTL.total_seconds()),
        )
        return response

    return _render_auth_template(
        request,
        "login.html",
        {
            "step": "mfa",
            "mode": "recovery",
            "csrf_token": session.csrf_token,
            "error": _GENERIC_MFA_ERROR,
        },
        status_code=status.HTTP_401_UNAUTHORIZED,
    )


@router.post("/logout")
async def post_logout(
    request: Request,
    csrf_token: str = Form(default=""),
) -> Response:
    db = get_db(request)
    secure = is_secure_cookie(request)
    client_ip = get_client_ip(request)
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)

    if raw_token:
        with db.read_conn() as conn:
            session = get_session(conn, raw_token)
        if session is not None:
            if not verify_csrf_token(session.csrf_token, csrf_token):
                return HTMLResponse(
                    content=(
                        "<!DOCTYPE html><html lang=\"en\"><head>"
                        "<meta charset=\"utf-8\">"
                        f"<title>{html.escape(APP_NAME)} — Forbidden</title>"
                        f"<script>{PREPAINT_THEME_SCRIPT}</script>"
                        "</head><body><main>"
                        f"<p role=\"alert\">{html.escape(_BAD_CSRF_ERROR)}</p>"
                        "</main></body></html>"
                    ),
                    status_code=status.HTTP_403_FORBIDDEN,
                )
            async with db.write_tx() as conn:
                revoke_session(conn, session.id)
                _record_audit(
                    conn,
                    actor_user_id=session.user_id,
                    event_type="logout",
                    target_ref=None,
                    client_ip=client_ip,
                )

    response = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    clear_session_cookie(response, secure)
    return response
