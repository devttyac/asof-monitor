"""FastAPI application factory, security headers, and shared request dependencies."""

from __future__ import annotations

import base64
import hashlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from asof_monitor.config import Settings, load_settings
from asof_monitor.db import DatabaseBusyError, DatabaseManager
from asof_monitor.labels import LABELS
from asof_monitor.security import (
    SESSION_COOKIE_NAME,
    SessionRecord,
    extract_client_ip,
    get_session,
    should_set_secure_cookie,
    touch_session,
)

PACKAGE_DIR = Path(__file__).resolve().parent
STATIC_DIR = PACKAGE_DIR / "static"
TEMPLATES_DIR = PACKAGE_DIR / "templates"

APP_NAME = "ASOF Monitor"

# Single shared pre-paint theme initializer; templates must emit verbatim inside
# <script>{{ prepaint_theme_script | safe }}</script> with zero extra whitespace
# so the CSP SHA-256 hash matches byte-for-byte (G3-D4-I-01).
PREPAINT_THEME_SCRIPT = (
    '(function(){var t=null;try{var s=localStorage.getItem("asof-theme");'
    'if(s==="light"||s==="dark"){t=s;}}catch(e){}'
    'if(!t){try{t=window.matchMedia&&'
    'window.matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light";}'
    'catch(e){t="light";}}'
    'try{document.documentElement.setAttribute("data-theme",t);}catch(e){}})();'
)

PREPAINT_THEME_SCRIPT_SHA256 = base64.b64encode(
    hashlib.sha256(PREPAINT_THEME_SCRIPT.encode("utf-8")).digest()
).decode("ascii")

CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    f"script-src 'self' 'sha256-{PREPAINT_THEME_SCRIPT_SHA256}'; "
    "style-src 'self'; "
    "font-src 'self'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)

_NO_STORE_PREFIXES = ("/setup", "/login", "/admin", "/wiki", "/logout")


@dataclass(frozen=True, slots=True)
class UserRecord:
    """Authenticated or pending-MFA user record (excludes secrets/hashes)."""

    id: int
    username: str
    role_id: str
    mfa_enabled: int
    is_active: int
    created_at: str
    updated_at: str


def _requires_no_store(path: str) -> bool:
    if path == "/":
        return True
    for prefix in _NO_STORE_PREFIXES:
        if path == prefix or path.startswith(f"{prefix}/"):
            return True
    return False


def get_db(request: Request) -> DatabaseManager:
    """Return the application ``DatabaseManager`` instance."""
    return request.app.state.db


def get_settings(request: Request) -> Settings:
    """Return the immutable application ``Settings`` instance."""
    return request.app.state.settings


def get_templates(request: Request) -> Jinja2Templates:
    """Return the configured ``Jinja2Templates`` renderer."""
    return request.app.state.templates


def get_client_ip(request: Request) -> str:
    """Resolve client IP honoring ``X-Forwarded-For`` only from trusted proxies."""
    settings = get_settings(request)
    remote_host = request.client.host if request.client is not None else ""
    x_forwarded_for = request.headers.get("x-forwarded-for")
    return extract_client_ip(
        remote_host,
        x_forwarded_for,
        settings.trusted_proxy_ips,
    )


def is_secure_cookie(request: Request) -> bool:
    """Determine whether cookies should set the ``Secure`` attribute."""
    settings = get_settings(request)
    remote_host = request.client.host if request.client is not None else ""
    x_forwarded_proto = request.headers.get("x-forwarded-proto")
    return should_set_secure_cookie(
        settings.cookie_secure,
        request.url.scheme,
        remote_host,
        x_forwarded_proto,
        settings.trusted_proxy_ips,
    )


def has_any_user(db: DatabaseManager) -> bool:
    """Return True if at least one user row exists in SQLite."""
    with db.read_conn() as conn:
        row = conn.execute("SELECT 1 FROM users LIMIT 1").fetchone()
    return row is not None


async def get_current_session_and_user(
    request: Request,
    *,
    touch: bool = False,
) -> tuple[SessionRecord, UserRecord] | None:
    """Return ``(session, user)`` for an active session cookie, or ``None``.

    Returns sessions in either ``pending_mfa`` or ``authenticated`` stage so
    callers can enforce stage-specific redirects or denials.
    """
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        return None

    db = get_db(request)
    with db.read_conn() as conn:
        session = get_session(conn, raw_token)
        if session is None:
            return None
        row = conn.execute(
            """
            SELECT id, username, role_id, mfa_enabled, is_active, created_at, updated_at
            FROM users
            WHERE id = ?
            """,
            (session.user_id,),
        ).fetchone()
        if row is None or int(row["is_active"]) != 1:
            return None
        user = UserRecord(
            id=int(row["id"]),
            username=str(row["username"]),
            role_id=str(row["role_id"]),
            mfa_enabled=int(row["mfa_enabled"]),
            is_active=int(row["is_active"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    if touch:
        async with db.write_tx() as conn:
            touch_session(conn, session.id)

    return session, user


async def require_authenticated_user(
    request: Request,
) -> tuple[SessionRecord, UserRecord]:
    """Require an active ``authenticated`` session for an active user."""
    auth_ctx = await get_current_session_and_user(request, touch=True)
    if auth_ctx is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    session, user = auth_ctx
    if session.auth_stage != "authenticated":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Multi-factor authentication required.",
        )
    if user.is_active != 1:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return session, user


async def require_admin(request: Request) -> tuple[SessionRecord, UserRecord]:
    """Require an active ``authenticated`` session owned by an active admin."""
    auth_ctx = await get_current_session_and_user(request, touch=True)
    if auth_ctx is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    session, user = auth_ctx
    if (
        session.auth_stage != "authenticated"
        or user.role_id != "admin"
        or user.is_active != 1
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator access required.",
        )
    return session, user


def set_session_cookie(
    response: Response,
    raw_token: str,
    secure: bool,
    max_age: int,
) -> None:
    """Attach the HttpOnly SameSite=Lax session cookie to ``response``."""
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        max_age=max_age,
        httponly=True,
        samesite="lax",
        path="/",
        secure=secure,
    )


def clear_session_cookie(response: Response, secure: bool) -> None:
    """Expire the session cookie on ``response``."""
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=secure,
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure a FastAPI application instance.

    Intended for use with ``uvicorn --factory asof_monitor.main:create_app``.
    """
    resolved_settings = settings or load_settings()
    db = DatabaseManager(
        resolved_settings.db_path,
        static_dir=STATIC_DIR,
        run_retention_days=resolved_settings.run_retention_days,
        audit_retention_days=resolved_settings.audit_retention_days,
    )
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    templates.env.globals["LABELS"] = LABELS
    templates.env.globals["labels"] = LABELS
    templates.env.globals["prepaint_theme_script"] = PREPAINT_THEME_SCRIPT
    templates.env.globals["app_name"] = APP_NAME

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        application.state.db.init_db()
        application.state.db.prune_retention_data()
        yield

    app = FastAPI(title=APP_NAME, lifespan=lifespan)
    app.state.settings = resolved_settings
    app.state.db = db
    app.state.templates = templates

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["X-Frame-Options"] = "DENY"
        if _requires_no_store(request.url.path):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
        return response

    @app.exception_handler(DatabaseBusyError)
    async def handle_database_busy(
        request: Request,
        exc: DatabaseBusyError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Database temporarily busy. Please retry."},
        )

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR), check_dir=False), name="static")

    from asof_monitor.routers import admin, api_ingest, auth, dashboard, wiki

    app.include_router(auth.router)
    app.include_router(dashboard.router)
    app.include_router(admin.router)
    app.include_router(wiki.router)
    app.include_router(api_ingest.router)

    return app
