"""Operator documentation wiki route for ASOF Monitor."""

from __future__ import annotations

import html
from typing import Any

from fastapi import APIRouter, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from jinja2 import TemplateNotFound

from asof_monitor.labels import LABELS
from asof_monitor.main import (
    APP_NAME,
    PREPAINT_THEME_SCRIPT,
    get_current_session_and_user,
    get_db,
    get_settings,
    get_templates,
    has_any_user,
)

router = APIRouter(tags=["wiki"])


def _load_instance_settings(db: Any) -> dict[str, Any]:
    with db.read_conn() as conn:
        row = conn.execute(
            """
            SELECT id, instance_name, display_timezone,
                   default_first_run_buffer_hrs, default_mute_hours, updated_at
            FROM instance_settings
            WHERE id = 1
            """
        ).fetchone()
    if row is None:
        return {
            "id": 1,
            "instance_name": APP_NAME,
            "display_timezone": "UTC",
            "default_first_run_buffer_hrs": 24,
            "default_mute_hours": 8,
            "updated_at": "",
        }
    return {
        "id": int(row["id"]),
        "instance_name": str(row["instance_name"]),
        "display_timezone": str(row["display_timezone"]),
        "default_first_run_buffer_hrs": int(row["default_first_run_buffer_hrs"]),
        "default_mute_hours": int(row["default_mute_hours"]),
        "updated_at": str(row["updated_at"]),
    }


def _wiki_fallback_html(context: dict[str, Any], *, status_code: int) -> HTMLResponse:
    user = context["user"]
    escaped_user = html.escape(user.username, quote=True)
    escaped_title = html.escape(str(context["instance_settings"]["instance_name"]), quote=True)
    escaped_csrf = html.escape(str(context["csrf_token"]), quote=True)
    warn_days = int(context["key_rotation_warn_days"])

    labels_items = "".join(
        f"<li>{html.escape(str(value), quote=True)}</li>" for value in context["labels"].values()
    )
    body = (
        f"<h1>{escaped_title} — Guide</h1>"
        f"<p>Signed in as {escaped_user}.</p>"
        f"<p>Key rotation reminder: every {warn_days} days.</p>"
        f"<section><h2>Glossary</h2><ul>{labels_items}</ul></section>"
        '<p><a href="/">Back to dashboard</a></p>'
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
        f"<title>{escaped_title} — Wiki</title>"
        f"<script>{PREPAINT_THEME_SCRIPT}</script>"
        "</head>"
        f"<body><main>{body}</main></body>"
        "</html>"
    )
    return HTMLResponse(content=doc, status_code=status_code)


@router.get("/wiki")
async def get_wiki(request: Request) -> Response:
    db = get_db(request)
    if not has_any_user(db):
        return RedirectResponse(url="/setup", status_code=status.HTTP_303_SEE_OTHER)

    auth_ctx = await get_current_session_and_user(request, touch=True)
    if auth_ctx is None or auth_ctx[0].auth_stage != "authenticated":
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)

    session, user = auth_ctx

    settings = get_settings(request)
    instance_settings = _load_instance_settings(db)

    context: dict[str, Any] = {
        "user": user,
        "csrf_token": session.csrf_token,
        "labels": LABELS,
        "instance_settings": instance_settings,
        "key_rotation_warn_days": settings.key_rotation_warn_days,
    }

    templates = get_templates(request)
    try:
        return templates.TemplateResponse(
            request=request,
            name="wiki.html",
            context=context,
            status_code=status.HTTP_200_OK,
        )
    except TemplateNotFound:
        return _wiki_fallback_html(context, status_code=status.HTTP_200_OK)
