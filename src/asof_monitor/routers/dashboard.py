"""Operator dashboard routes for ASOF Monitor.

Strictly separated from administrator security controls: queries and renders
only operational job, run, machine, discovery candidate, and aggregate
alert-channel status data.
"""

from __future__ import annotations

import html
import sqlite3
from datetime import datetime, timedelta, timezone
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
from asof_monitor.security import DecryptionError, decrypt_secret, verify_csrf_token
from asof_monitor.ssrf import (
    WebhookBlockedError,
    WebhookDeliveryError,
    deliver_webhook,
)

router = APIRouter(tags=["dashboard"])

_VALID_TABS = frozenset({"all", "failed", "healthy", "late", "paused"})
_MAX_FIRST_RUN_BUFFER_HRS = 8760
_MACHINE_ONLINE_WINDOW = timedelta(minutes=15)
_SPARKLINE_RUN_LIMIT = 12
_SPARKLINE_WIDTH = 120
_SPARKLINE_TOP_Y = 4
_SPARKLINE_MID_Y = 12
_SPARKLINE_BOT_Y = 20
_SPARKLINE_PAD_X = 4


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_utc_iso(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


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


def _load_instance_settings(conn: sqlite3.Connection) -> dict[str, Any]:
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


def _build_sparkline(
    runs_chronological: list[dict[str, Any]],
    *,
    is_paused: bool,
) -> tuple[list[dict[str, Any]], str, str]:
    """Return ``(points, polyline_points_attr, path_d_attr)`` for a compact SVG sparkline."""
    span_x = _SPARKLINE_WIDTH - (2 * _SPARKLINE_PAD_X)

    if is_paused or not runs_chronological:
        points = [
            {"x": _SPARKLINE_PAD_X, "y": _SPARKLINE_MID_Y, "status": "paused" if is_paused else "none"},
            {"x": _SPARKLINE_WIDTH - _SPARKLINE_PAD_X, "y": _SPARKLINE_MID_Y, "status": "paused" if is_paused else "none"},
        ]
    else:
        count = len(runs_chronological)
        points = []
        for idx, run in enumerate(runs_chronological):
            if count == 1:
                x = _SPARKLINE_WIDTH // 2
            else:
                x = round(_SPARKLINE_PAD_X + (span_x * idx) / (count - 1), 1)
            run_status = str(run["status"])
            if run_status == "succeeded":
                y = _SPARKLINE_TOP_Y
            elif run_status in {"failed", "missed"}:
                y = _SPARKLINE_BOT_Y
            else:
                y = _SPARKLINE_MID_Y
            points.append({"x": x, "y": y, "status": run_status})

    polyline = " ".join(f"{pt['x']},{pt['y']}" for pt in points)
    path_d = " ".join(
        f"{'M' if idx == 0 else 'L'} {pt['x']} {pt['y']}" for idx, pt in enumerate(points)
    )
    return points, polyline, path_d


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


def _dashboard_fallback_html(context: dict[str, Any], *, status_code: int) -> HTMLResponse:
    user = context["user"]
    csrf_token = str(context["csrf_token"])
    instance_settings = context["instance_settings"]
    kpis = context["kpis"]
    jobs = context["jobs"]
    waiting_count = int(context["waiting_count"])
    spotlight = context["spotlight_candidate"]
    alert_enabled = bool(context["alert_channel_enabled"])

    escaped_title = html.escape(str(instance_settings["instance_name"]), quote=True)
    escaped_user = html.escape(user.username, quote=True)
    escaped_csrf = html.escape(csrf_token, quote=True)
    channel_text = "Alert channel active" if alert_enabled else "Alert channel not configured"

    if waiting_count == 0 or spotlight is None:
        discovery_html = "<p>No new unmonitored jobs reported.</p>"
    else:
        slug = html.escape(str(spotlight["job_slug"]), quote=True)
        machine = html.escape(str(spotlight["machine_display_name"]), quote=True)
        cand_id = int(spotlight["id"])
        default_buf = int(context["default_buffer_hrs"])
        discovery_html = (
            f"<p>Waiting review ({waiting_count}): {slug} on {machine}</p>"
            '<form method="post" action="/jobs/adopt">'
            f'<input type="hidden" name="csrf_token" value="{escaped_csrf}">'
            f'<input type="hidden" name="candidate_id" value="{cand_id}">'
            f'<input type="number" name="first_run_buffer_hrs" value="{default_buf}" min="0">'
            '<button type="submit">Start Monitoring</button>'
            "</form>"
        )

    job_rows: list[str] = []
    for job in jobs:
        jname = html.escape(str(job["display_name"]), quote=True)
        jstatus = html.escape(str(job["status"]), quote=True)
        jmachine = html.escape(str(job["machine_display_name"]), quote=True)
        job_rows.append(f"<li>{jname} ({jmachine}) — {jstatus}</li>")
    jobs_html = f"<ul>{''.join(job_rows)}</ul>" if job_rows else "<p>No monitored jobs yet.</p>"

    body = (
        f"<header><h1>{escaped_title}</h1>"
        f"<p>Signed in as {escaped_user}.</p>"
        '<form method="post" action="/logout">'
        f'<input type="hidden" name="csrf_token" value="{escaped_csrf}">'
        '<button type="submit">Sign out</button>'
        "</form></header>"
        "<section><h2>Summary</h2>"
        f"<p>Total: {int(kpis['total_jobs'])} | "
        f"Failed: {int(kpis['failed_count'])} | "
        f"Healthy: {int(kpis['healthy_count'])} | "
        f"Late: {int(kpis['late_count'])} | "
        f"Paused: {int(kpis['paused_count'])}</p>"
        f"<p>{html.escape(channel_text, quote=True)}</p></section>"
        f"<section><h2>Newly Detected Jobs</h2>{discovery_html}</section>"
        f"<section><h2>Monitored Jobs</h2>{jobs_html}</section>"
    )
    doc = (
        "<!DOCTYPE html>"
        '<html lang="en">'
        "<head>"
        '<meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{escaped_title}</title>"
        f"<script>{PREPAINT_THEME_SCRIPT}</script>"
        "</head>"
        f"<body><main>{body}</main></body>"
        "</html>"
    )
    return HTMLResponse(content=doc, status_code=status_code)


async def _guard_dashboard_session(request: Request) -> tuple[tuple[Any, Any] | None, Response | None]:
    db = get_db(request)
    if not has_any_user(db):
        return None, RedirectResponse(url="/setup", status_code=status.HTTP_303_SEE_OTHER)

    auth_ctx = await get_current_session_and_user(request, touch=True)
    if auth_ctx is None:
        return None, RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)

    session, _user = auth_ctx
    if session.auth_stage == "pending_mfa":
        return None, RedirectResponse(url="/login/mfa", status_code=status.HTTP_303_SEE_OTHER)

    return auth_ctx, None


@router.get("/")
async def get_dashboard(
    request: Request,
    tab: str = "all",
    alert_test: str | None = None,
) -> Response:
    auth_ctx, redirect_resp = await _guard_dashboard_session(request)
    if redirect_resp is not None or auth_ctx is None:
        return redirect_resp  # type: ignore[return-value]
    session, user = auth_ctx

    active_tab = tab.strip().lower() if isinstance(tab, str) else "all"
    if active_tab not in _VALID_TABS:
        active_tab = "all"

    now = _utc_now()
    db = get_db(request)

    with db.read_conn() as conn:
        instance_settings = _load_instance_settings(conn)

        machine_rows = conn.execute(
            """
            SELECT id, machine_slug, display_name, os_info, first_seen_at, last_seen_at
            FROM machines
            ORDER BY display_name ASC, id ASC
            """
        ).fetchall()

        job_rows = conn.execute(
            """
            SELECT
                j.id, j.machine_id, j.job_slug, j.display_name, j.schedule_expr,
                j.first_run_buffer_hrs, j.muted_until, j.is_paused, j.created_at,
                m.machine_slug, m.display_name AS machine_display_name,
                m.last_seen_at AS machine_last_seen_at
            FROM jobs j
            JOIN machines m ON m.id = j.machine_id
            ORDER BY j.display_name ASC, j.id ASC
            """
        ).fetchall()

        run_history_rows = conn.execute(
            """
            SELECT id, job_id, status, duration_ms, summary, started_at, recorded_at, seen_at, seen_by
            FROM (
                SELECT
                    id, job_id, status, duration_ms, summary, started_at, recorded_at, seen_at, seen_by,
                    ROW_NUMBER() OVER (
                        PARTITION BY job_id
                        ORDER BY recorded_at DESC, id DESC
                    ) AS rn
                FROM runs
            )
            WHERE rn <= ?
            ORDER BY job_id ASC, recorded_at DESC, id DESC
            """,
            (_SPARKLINE_RUN_LIMIT,),
        ).fetchall()

        candidate_rows = conn.execute(
            """
            SELECT
                dc.id, dc.machine_id, dc.job_slug, dc.schedule_expr, dc.state,
                dc.first_detected_at, dc.last_detected_at,
                m.machine_slug, m.display_name AS machine_display_name
            FROM discovered_candidates dc
            JOIN machines m ON m.id = dc.machine_id
            WHERE dc.state = 'waiting_review'
            ORDER BY dc.last_detected_at DESC, dc.id ASC
            """
        ).fetchall()

        recent_run_rows = conn.execute(
            """
            SELECT
                r.id, r.job_id, r.status, r.duration_ms, r.summary,
                r.started_at, r.recorded_at, r.seen_at, r.seen_by,
                j.job_slug, j.display_name AS job_display_name,
                m.machine_slug, m.display_name AS machine_display_name
            FROM runs r
            JOIN jobs j ON j.id = r.job_id
            JOIN machines m ON m.id = j.machine_id
            ORDER BY r.recorded_at DESC, r.id DESC
            LIMIT 15
            """
        ).fetchall()

        channel_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM alert_webhooks WHERE is_enabled = 1"
        ).fetchone()
        alert_channel_enabled = bool(channel_row is not None and int(channel_row["cnt"]) > 0)

    runs_by_job: dict[int, list[dict[str, Any]]] = {}
    for r in run_history_rows:
        jid = int(r["job_id"])
        runs_by_job.setdefault(jid, []).append(
            {
                "id": int(r["id"]),
                "job_id": jid,
                "status": str(r["status"]),
                "duration_ms": int(r["duration_ms"]) if r["duration_ms"] is not None else None,
                "summary": str(r["summary"]) if r["summary"] is not None else None,
                "started_at": str(r["started_at"]),
                "recorded_at": str(r["recorded_at"]),
                "seen_at": str(r["seen_at"]) if r["seen_at"] is not None else None,
                "seen_by": int(r["seen_by"]) if r["seen_by"] is not None else None,
            }
        )

    machines: list[dict[str, Any]] = []
    machines_online_count = 0
    for m in machine_rows:
        last_seen_dt = _parse_utc_iso(str(m["last_seen_at"]))
        is_online = bool(last_seen_dt is not None and (now - last_seen_dt) <= _MACHINE_ONLINE_WINDOW)
        if is_online:
            machines_online_count += 1
        machines.append(
            {
                "id": int(m["id"]),
                "machine_slug": str(m["machine_slug"]),
                "display_name": str(m["display_name"]),
                "os_info": str(m["os_info"]) if m["os_info"] is not None else None,
                "first_seen_at": str(m["first_seen_at"]),
                "last_seen_at": str(m["last_seen_at"]),
                "is_online": is_online,
            }
        )

    failed_count = 0
    healthy_count = 0
    late_count = 0
    paused_count = 0
    active_alerts_count = 0
    all_jobs: list[dict[str, Any]] = []

    for j in job_rows:
        jid = int(j["id"])
        is_paused = int(j["is_paused"]) == 1
        recent_desc = runs_by_job.get(jid, [])
        latest_run = recent_desc[0] if recent_desc else None
        runs_chrono = list(reversed(recent_desc))

        muted_until_str = str(j["muted_until"]) if j["muted_until"] is not None else None
        muted_until_dt = _parse_utc_iso(muted_until_str)
        is_muted = bool(muted_until_dt is not None and muted_until_dt > now)

        if is_paused:
            job_status = "paused"
            paused_count += 1
        elif latest_run is not None:
            latest_status = str(latest_run["status"])
            if latest_status == "failed":
                job_status = "failed"
                failed_count += 1
            elif latest_status == "missed":
                job_status = "late"
                late_count += 1
            else:
                job_status = "healthy"
                healthy_count += 1
        else:
            created_dt = _parse_utc_iso(str(j["created_at"]))
            buffer_hrs = int(j["first_run_buffer_hrs"])
            is_late = False
            if created_dt is not None:
                try:
                    is_late = now > (created_dt + timedelta(hours=buffer_hrs))
                except OverflowError:
                    is_late = False
            if is_late:
                job_status = "late"
                late_count += 1
            else:
                job_status = "healthy"
                healthy_count += 1

        if job_status in {"failed", "late"} and not is_muted:
            active_alerts_count += 1

        sparkline_points, sparkline_polyline, sparkline_path = _build_sparkline(
            runs_chrono,
            is_paused=is_paused,
        )

        all_jobs.append(
            {
                "id": jid,
                "machine_id": int(j["machine_id"]),
                "machine_slug": str(j["machine_slug"]),
                "machine_display_name": str(j["machine_display_name"]),
                "job_slug": str(j["job_slug"]),
                "display_name": str(j["display_name"]),
                "schedule_expr": str(j["schedule_expr"]),
                "first_run_buffer_hrs": int(j["first_run_buffer_hrs"]),
                "muted_until": muted_until_str,
                "is_muted": is_muted,
                "is_paused": is_paused,
                "created_at": str(j["created_at"]),
                "status": job_status,
                "latest_run": latest_run,
                "sparkline_points": sparkline_points,
                "sparkline_polyline": sparkline_polyline,
                "sparkline_path": sparkline_path,
            }
        )

    if active_tab == "all":
        visible_jobs = all_jobs
    else:
        visible_jobs = [job for job in all_jobs if job["status"] == active_tab]

    waiting_candidates: list[dict[str, Any]] = [
        {
            "id": int(c["id"]),
            "machine_id": int(c["machine_id"]),
            "machine_slug": str(c["machine_slug"]),
            "machine_display_name": str(c["machine_display_name"]),
            "job_slug": str(c["job_slug"]),
            "schedule_expr": str(c["schedule_expr"]),
            "state": str(c["state"]),
            "first_detected_at": str(c["first_detected_at"]),
            "last_detected_at": str(c["last_detected_at"]),
        }
        for c in candidate_rows
    ]
    waiting_count = len(waiting_candidates)
    spotlight_candidate = waiting_candidates[0] if waiting_candidates else None

    recent_runs: list[dict[str, Any]] = [
        {
            "id": int(r["id"]),
            "job_id": int(r["job_id"]),
            "job_slug": str(r["job_slug"]),
            "job_display_name": str(r["job_display_name"]),
            "machine_slug": str(r["machine_slug"]),
            "machine_display_name": str(r["machine_display_name"]),
            "status": str(r["status"]),
            "duration_ms": int(r["duration_ms"]) if r["duration_ms"] is not None else None,
            "summary": str(r["summary"]) if r["summary"] is not None else None,
            "started_at": str(r["started_at"]),
            "recorded_at": str(r["recorded_at"]),
            "seen_at": str(r["seen_at"]) if r["seen_at"] is not None else None,
            "seen_by": int(r["seen_by"]) if r["seen_by"] is not None else None,
        }
        for r in recent_run_rows
    ]

    total_jobs = failed_count + healthy_count + late_count + paused_count
    kpis = {
        "total_jobs": total_jobs,
        "failed_count": failed_count,
        "healthy_count": healthy_count,
        "late_count": late_count,
        "paused_count": paused_count,
        "active_alerts_count": active_alerts_count,
        "waiting_review_count": waiting_count,
        "machines_online_count": machines_online_count,
        "machines_total_count": len(machines),
    }

    safe_alert_test = alert_test if alert_test in {"ok", "none", "failed"} else None

    context: dict[str, Any] = {
        "user": user,
        "csrf_token": session.csrf_token,
        "instance_settings": instance_settings,
        "active_tab": active_tab,
        "kpis": kpis,
        "jobs": visible_jobs,
        "spotlight_candidate": spotlight_candidate,
        "waiting_candidates": waiting_candidates,
        "waiting_count": waiting_count,
        "machines": machines,
        "recent_runs": recent_runs,
        "alert_channel_enabled": alert_channel_enabled,
        "alert_test": safe_alert_test,
        "default_mute_hours": instance_settings["default_mute_hours"],
        "default_buffer_hrs": instance_settings["default_first_run_buffer_hrs"],
        "display_timezone": instance_settings["display_timezone"],
    }

    templates = get_templates(request)
    try:
        return templates.TemplateResponse(
            request=request,
            name="dashboard.html",
            context=context,
            status_code=status.HTTP_200_OK,
        )
    except TemplateNotFound:
        return _dashboard_fallback_html(context, status_code=status.HTTP_200_OK)


@router.post("/jobs/adopt")
async def post_adopt_job(
    request: Request,
    csrf_token: str = Form(default=""),
    candidate_id: str = Form(default=""),
    first_run_buffer_hrs: str = Form(default="24"),
) -> Response:
    auth_ctx, redirect_resp = await _guard_dashboard_session(request)
    if redirect_resp is not None or auth_ctx is None:
        return redirect_resp  # type: ignore[return-value]
    session, user = auth_ctx

    if not verify_csrf_token(session.csrf_token, csrf_token):
        return _simple_error_page(
            "Forbidden",
            "Invalid or missing security token. Please refresh and try again.",
            status.HTTP_403_FORBIDDEN,
        )

    try:
        parsed_candidate_id = int(candidate_id)
        parsed_buffer = int(first_run_buffer_hrs)
    except ValueError:
        return _simple_error_page(
            "Invalid Input",
            "Candidate ID and first-run buffer hours must be valid integers.",
            422,
        )

    if not (0 <= parsed_buffer <= _MAX_FIRST_RUN_BUFFER_HRS):
        return _simple_error_page(
            "Invalid Input",
            f"First-run buffer hours must be between 0 and {_MAX_FIRST_RUN_BUFFER_HRS}.",
            422,
        )

    db = get_db(request)
    client_ip = get_client_ip(request)
    now_iso = _format_utc_iso(_utc_now())
    missing = False

    async with db.write_tx() as conn:
        cand = conn.execute(
            """
            SELECT id, machine_id, job_slug, schedule_expr, state
            FROM discovered_candidates
            WHERE id = ? AND state = 'waiting_review'
            """,
            (parsed_candidate_id,),
        ).fetchone()
        if cand is None:
            missing = True
        else:
            job_slug = str(cand["job_slug"])
            display_name = job_slug.replace("-", " ").replace("_", " ").strip().title() or job_slug
            conn.execute(
                """
                INSERT INTO jobs (
                    machine_id, job_slug, display_name, schedule_expr,
                    first_run_buffer_hrs, is_paused, created_at
                )
                VALUES (?, ?, ?, ?, ?, 0, ?)
                ON CONFLICT(machine_id, job_slug) DO UPDATE SET
                    first_run_buffer_hrs = excluded.first_run_buffer_hrs,
                    schedule_expr = excluded.schedule_expr,
                    is_paused = 0
                """,
                (
                    int(cand["machine_id"]),
                    job_slug,
                    display_name,
                    str(cand["schedule_expr"]),
                    parsed_buffer,
                    now_iso,
                ),
            )
            conn.execute(
                "UPDATE discovered_candidates SET state = 'already_monitored' WHERE id = ?",
                (parsed_candidate_id,),
            )
            _record_audit(
                conn,
                actor_user_id=user.id,
                event_type="job_adopted",
                target_ref=f"{int(cand['machine_id'])}:{job_slug}",
                client_ip=client_ip,
            )

    if missing:
        return _simple_error_page("Not Found", "Discovered job candidate not found.", status.HTTP_404_NOT_FOUND)

    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/runs/{run_id}/mark-seen")
async def post_mark_run_seen(
    request: Request,
    run_id: int,
    csrf_token: str = Form(default=""),
) -> Response:
    auth_ctx, redirect_resp = await _guard_dashboard_session(request)
    if redirect_resp is not None or auth_ctx is None:
        return redirect_resp  # type: ignore[return-value]
    session, user = auth_ctx

    if not verify_csrf_token(session.csrf_token, csrf_token):
        return _simple_error_page(
            "Forbidden",
            "Invalid or missing security token. Please refresh and try again.",
            status.HTTP_403_FORBIDDEN,
        )

    db = get_db(request)
    client_ip = get_client_ip(request)
    now_iso = _format_utc_iso(_utc_now())
    missing = False

    async with db.write_tx() as conn:
        cur = conn.execute(
            "UPDATE runs SET seen_at = ?, seen_by = ? WHERE id = ?",
            (now_iso, user.id, run_id),
        )
        if cur.rowcount == 0:
            missing = True
        else:
            _record_audit(
                conn,
                actor_user_id=user.id,
                event_type="run_marked_seen",
                target_ref=f"run:{run_id}",
                client_ip=client_ip,
            )

    if missing:
        return _simple_error_page("Not Found", "Run record not found.", status.HTTP_404_NOT_FOUND)

    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/alerts/mute")
async def post_mute_alerts(
    request: Request,
    csrf_token: str = Form(default=""),
    job_id: str | None = Form(default=None),
    hours: str | None = Form(default=None),
) -> Response:
    auth_ctx, redirect_resp = await _guard_dashboard_session(request)
    if redirect_resp is not None or auth_ctx is None:
        return redirect_resp  # type: ignore[return-value]
    session, user = auth_ctx

    if not verify_csrf_token(session.csrf_token, csrf_token):
        return _simple_error_page(
            "Forbidden",
            "Invalid or missing security token. Please refresh and try again.",
            status.HTTP_403_FORBIDDEN,
        )

    db = get_db(request)
    client_ip = get_client_ip(request)

    parsed_job_id: int | None = None
    if job_id is not None and job_id.strip():
        try:
            parsed_job_id = int(job_id.strip())
        except ValueError:
            return _simple_error_page("Invalid Input", "Job ID must be a valid integer.", 422)

    if hours is not None and hours.strip():
        try:
            mute_hours = int(hours.strip())
        except ValueError:
            return _simple_error_page("Invalid Input", "Mute hours must be a valid integer.", 422)
    else:
        with db.read_conn() as conn:
            settings_row = _load_instance_settings(conn)
            mute_hours = int(settings_row["default_mute_hours"])

    if not (1 <= mute_hours <= 168):
        return _simple_error_page(
            "Invalid Input",
            "Mute duration must be between 1 and 168 hours.",
            422,
        )

    muted_until = _format_utc_iso(_utc_now() + timedelta(hours=mute_hours))
    missing = False

    async with db.write_tx() as conn:
        if parsed_job_id is not None:
            cur = conn.execute(
                "UPDATE jobs SET muted_until = ? WHERE id = ?",
                (muted_until, parsed_job_id),
            )
            if cur.rowcount == 0:
                missing = True
            else:
                _record_audit(
                    conn,
                    actor_user_id=user.id,
                    event_type="alerts_muted",
                    target_ref=f"job:{parsed_job_id}:{mute_hours}h",
                    client_ip=client_ip,
                )
        else:
            conn.execute(
                "UPDATE jobs SET muted_until = ? WHERE is_paused = 0",
                (muted_until,),
            )
            _record_audit(
                conn,
                actor_user_id=user.id,
                event_type="alerts_muted",
                target_ref=f"all:{mute_hours}h",
                client_ip=client_ip,
            )

    if missing:
        return _simple_error_page("Not Found", "Job not found.", status.HTTP_404_NOT_FOUND)

    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/alerts/test")
async def post_test_alert(
    request: Request,
    csrf_token: str = Form(default=""),
) -> Response:
    auth_ctx, redirect_resp = await _guard_dashboard_session(request)
    if redirect_resp is not None or auth_ctx is None:
        return redirect_resp  # type: ignore[return-value]
    session, user = auth_ctx

    if not verify_csrf_token(session.csrf_token, csrf_token):
        return _simple_error_page(
            "Forbidden",
            "Invalid or missing security token. Please refresh and try again.",
            status.HTTP_403_FORBIDDEN,
        )

    db = get_db(request)
    settings = get_settings(request)
    client_ip = get_client_ip(request)

    with db.read_conn() as conn:
        instance_settings = _load_instance_settings(conn)
        target_row = conn.execute(
            """
            SELECT id, label, url_enc, signing_secret_enc
            FROM alert_webhooks
            WHERE is_enabled = 1
            ORDER BY id ASC
            LIMIT 1
            """
        ).fetchone()

    if target_row is None:
        return RedirectResponse(url="/?alert_test=none", status_code=status.HTTP_303_SEE_OTHER)

    webhook_id = int(target_row["id"])
    now_iso = _format_utc_iso(_utc_now())

    try:
        destination_url = decrypt_secret(
            str(target_row["url_enc"]),
            settings.secret_key,
            purpose="webhook",
        )
        signing_secret: str | None = None
        if target_row["signing_secret_enc"]:
            signing_secret = decrypt_secret(
                str(target_row["signing_secret_enc"]),
                settings.secret_key,
                purpose="webhook_sig",
            )
    except DecryptionError:
        async with db.write_tx() as conn:
            conn.execute(
                "UPDATE alert_webhooks SET last_test_status = 0, last_test_at = ? WHERE id = ?",
                (now_iso, webhook_id),
            )
            _record_audit(
                conn,
                actor_user_id=user.id,
                event_type="alert_test_failed",
                target_ref=f"target:{webhook_id}",
                client_ip=client_ip,
            )
        return RedirectResponse(url="/?alert_test=failed", status_code=status.HTTP_303_SEE_OTHER)

    payload = {
        "event": "asof_monitor.test_alert",
        "instance_name": instance_settings["instance_name"],
        "sent_at": now_iso,
        "message": "Test alert triggered from ASOF Monitor dashboard.",
    }

    try:
        delivery = await deliver_webhook(
            destination_url,
            payload,
            allow_private_webhooks=settings.allow_private_webhooks,
            signing_secret=signing_secret,
        )
    except (WebhookBlockedError, WebhookDeliveryError):
        async with db.write_tx() as conn:
            conn.execute(
                "UPDATE alert_webhooks SET last_test_status = 0, last_test_at = ? WHERE id = ?",
                (_format_utc_iso(_utc_now()), webhook_id),
            )
            _record_audit(
                conn,
                actor_user_id=user.id,
                event_type="alert_test_failed",
                target_ref=f"target:{webhook_id}",
                client_ip=client_ip,
            )
        return RedirectResponse(url="/?alert_test=failed", status_code=status.HTTP_303_SEE_OTHER)

    async with db.write_tx() as conn:
        conn.execute(
            "UPDATE alert_webhooks SET last_test_status = ?, last_test_at = ? WHERE id = ?",
            (delivery.status_code, _format_utc_iso(_utc_now()), webhook_id),
        )
        _record_audit(
            conn,
            actor_user_id=user.id,
            event_type="alert_test_sent",
            target_ref=f"target:{webhook_id}:status={delivery.status_code}",
            client_ip=client_ip,
        )

    outcome = "ok" if delivery.ok else "failed"
    return RedirectResponse(url=f"/?alert_test={outcome}", status_code=status.HTTP_303_SEE_OTHER)
