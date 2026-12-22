<div align="center">

# ASOF Monitor

Self-hosted, deterministic observability monitor giving operations teams a unified dashboard, run-history sparklines, and signed webhook alerts for scheduled jobs.

[![License: MIT](https://img.shields.io/badge/license-MIT-c8a45e?style=flat-square)](LICENSE)
[![Python: >=3.12](https://img.shields.io/badge/python-%3E%3D3.12-2d3748?style=flat-square)](pyproject.toml)

[Preview](#preview) · [Quick Start](#quick-start) · [Architecture](#architecture) · [Security](SECURITY.md)

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/dashboard-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/dashboard-light.png">
  <img alt="ASOF Monitor web dashboard displaying scheduled job health, status counts, and 12-run sparklines" src="assets/dashboard-light.png" width="840">
</picture>

</div>

> [!IMPORTANT]
> **Deterministic & Trust Boundary:** Zero LLM, RAG, embedding, or agent calls. State stays in local SQLite, alerts use generic HMAC-SHA256 HTTPS JSON webhooks only (no native Slack or Discord formatters), private targets are blocked by default, and the dashboard refreshes manually (no polling loop).

## Why ASOF Monitor?

Scheduled jobs fail silently when logs sit scattered across hosts. Operations teams often catch broken backups or ETL tasks only after deadlines slip. ASOF Monitor consolidates outcomes in one self-hosted view without external SaaS dependencies.

- **Cross-host collection:** A standalone standard-library utility registers hosts, discovers schedules (crontab, systemd user timers, and macOS system LaunchDaemons; excludes user LaunchAgents), and reports outcomes using scoped keys.
- **Signal over noise:** Warm Obsidian Dark and Warm Alabaster Light themes highlight missed or failing runs with 12-run sparklines and acknowledgement actions.
- **Standards-based alerts:** Signed HTTPS JSON webhooks notify your receiver with DNS-pinned address validation.
- **Offline-first operation:** Self-hosted fonts eliminate external CDN requests, and a built-in Operator Wiki documents onboarding and recovery.

## Preview

<table>
  <tr>
    <td width="50%">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="assets/admin-dark.png">
        <source media="(prefers-color-scheme: light)" srcset="assets/admin-light.png">
        <img alt="ASOF Monitor admin console showing account security, API keys, webhooks, and retention controls" src="assets/admin-light.png" width="400">
      </picture><br>
      <strong>Admin Console</strong><br>
      Passwords, TOTP MFA, recovery codes, host keys, webhooks, and retention rules.
    </td>
    <td width="50%">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="assets/wiki-dark.png">
        <source media="(prefers-color-scheme: light)" srcset="assets/wiki-light.png">
        <img alt="ASOF Monitor operator wiki providing built-in setup and maintenance guidance" src="assets/wiki-light.png" width="400">
      </picture><br>
      <strong>Operator Wiki</strong><br>
      Self-hosted runbook for host onboarding, MFA recovery, and operations.
    </td>
  </tr>
</table>

## Quick Start

Distributed as GitHub source with `Dockerfile` and `docker-compose.yml` only (no PyPI, npm, crates.io, or Docker Hub packages).

1. **Configure:** Copy `.env.example` to `.env` and set `ASOF_SECRET_KEY` (`>= 32` UTF-8 bytes).

   ```bash
   cp .env.example .env
   python3 -c "import secrets; print(secrets.token_urlsafe(32))"
   ```

2. **Start:** Launch the single-worker container on loopback port `8000` (non-root UID `10001`).

   ```bash
   docker compose up --build -d
   ```

3. **Verify & setup:** Confirm `{"status":"ok"}`, then open `http://127.0.0.1:8000/setup` to provision the admin account.

   ```bash
   curl -fsS http://127.0.0.1:8000/healthz
   ```

**Local `uv` run:** Install with `uv sync --locked --extra dev`, set `ASOF_ENV=development`, and launch `uv run uvicorn --factory asof_monitor.main:create_app --host 127.0.0.1 --port 8000 --workers 1` (`--workers 1` protects SQLite WAL writes). Invoke the host CLI via `asof-host-ctl` or `python3 -m asof_host_ctl.cli` using `ASOF_API_KEY` or a mode-`0600` `--credentials-file`.

## Architecture

Host telemetry, authenticated administration, SQLite WAL storage, and SSRF-guarded webhook dispatch share one compact runtime.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg">
  <img alt="Layered architecture diagram showing host CLI ingestion, FastAPI security boundary, SQLite WAL storage, and SSRF-guarded webhook delivery" src="assets/architecture-light.svg" width="840">
</picture>

```mermaid
sequenceDiagram
  accDescr: Job run telemetry flows from asof-host-ctl report-run to POST /api/v1/ingest/run, SQLite WAL storage, DNS-pinned SSRF and HMAC-SHA256 guard, and HTTPS webhook receiver.
  participant CLI as asof-host-ctl
  participant API as POST /api/v1/ingest/run
  participant DB as SQLite WAL
  participant Guard as SSRF & HMAC-SHA256
  participant Hook as HTTPS Webhook Receiver
  CLI->>API: report-run + key
  API->>DB: Persist run record
  DB-->>API: Commit confirmed
  API->>Guard: DNS-pin alert target
  Guard->>Hook: Signed JSON POST
  Hook-->>Guard: HTTP 2xx ack
```

<details>
<summary>Environment Variables</summary>

| Variable | Default | Purpose |
| --- | --- | --- |
| `ASOF_DB_PATH` | `/data/asof_monitor.db` | SQLite database path (dev mode writes `.secret_key` beside it). |
| `ASOF_SECRET_KEY` | Required (prod) | Encryption/signing secret (`>= 32` UTF-8 bytes in production). |
| `ASOF_ENV` | `production` | `production` (fail-closed) or `development`. |
| `ASOF_COOKIE_SECURE` | `auto` | Cookie `Secure` attribute: `auto`, `true`, or `false`. |
| `ASOF_TRUSTED_PROXY_IPS` | Empty | Comma-separated proxy IPs/CIDRs trusted for forwarded headers. |
| `ASOF_ALLOW_PRIVATE_WEBHOOKS` | `false` | Permits RFC 1918 private webhook targets when `true` (loopback and link-local stay blocked). |
| `ASOF_KEY_ROTATION_WARN_DAYS` | `90` | Key age triggering rotation warnings. |
| `ASOF_RUN_RETENTION_DAYS` | `30` | Job run history retention days. |
| `ASOF_AUDIT_RETENTION_DAYS` | `90` | Audit log retention days. |

</details>

<details>
<summary>CLI Reference (<code>asof-host-ctl</code>)</summary>

Run as `asof-host-ctl` or `python3 -m asof_host_ctl.cli` (never bare `cli.py`). Common flags: `--url` (`ASOF_URL`), `--credentials-file PATH` (mode `0600`; or `ASOF_API_KEY`), `--allow-insecure-http`, `--timeout` (default `15`, max `300`). Exit codes: `0` ok, `1` HTTP/network, `2` validation/custody.

| Subcommand | Required | Optional |
| --- | --- | --- |
| `register` | `--machine-id` | `--hostname`, `--agent-version`, `--recorded-at` |
| `report-run` | `--machine-id`, `--job-key`, `--status` (`succeeded`, `failed`, `missed`) | `--duration-ms`, `--summary`, `--hostname`, `--started-at`, `--recorded-at` |
| `discover` | `--machine-id`, one of `--file PATH`, `--candidate JSON`, `--source crontab\|systemd-user\|launchd-daemons` | `--hostname`, `--launchd-dir PATH` (with `--source launchd-daemons`) |
| `check` | — | `--machine-id`, `--hostname`, `--auth` |

`--source launchd-daemons` scans `/Library/LaunchDaemons` read-only for non-Apple `.plist` schedules (ignoring `EnvironmentVariables`, symlink-safe, capped at 64 KiB per file and 200 candidates) and excludes user `LaunchAgents`. Pass `--launchd-dir PATH` only with `--source launchd-daemons` to override the directory.

</details>

<details>
<summary>HTTP Routes</summary>

| Method | Route | Purpose |
| --- | --- | --- |
| `GET`, `POST` | `/setup` | Initial admin provisioning. |
| `GET`, `POST` | `/login`, `/login/mfa`, `/login/recovery` | Password, TOTP, recovery sign-in. |
| `POST` | `/logout` | End session. |
| `GET` | `/` | Dashboard with 12-run sparklines. |
| `POST` | `/jobs/adopt`, `/runs/{run_id}/mark-seen` | Adopt jobs; acknowledge runs. |
| `POST` | `/alerts/mute`, `/alerts/test` | Mute alerts; send test webhook. |
| `GET` | `/admin` | Admin console. |
| `POST` | `/admin/password` | Rotate password. |
| `POST` | `/admin/mfa/init`, `/admin/mfa/confirm`, `/admin/mfa/regenerate`, `/admin/mfa/disable` | TOTP MFA lifecycle. |
| `POST` | `/admin/keys`, `/admin/keys/{key_id}/revoke` | Issue or revoke host keys. |
| `POST` | `/admin/webhooks`, `/admin/webhooks/{webhook_id}/test`, `/admin/webhooks/{webhook_id}/delete` | Manage HTTPS webhooks. |
| `POST` | `/admin/settings` | Update retention settings. |
| `GET` | `/wiki` | Operator Wiki. |
| `GET` | `/healthz` | Liveness probe (`{"status": "ok"}`). |
| `POST` | `/api/v1/machines/heartbeat`, `/api/v1/ingest/discover`, `/api/v1/ingest/run` | Host heartbeat, discovery, run ingest. |

</details>

<details>
<summary>Security Safeguards</summary>

- **Auth & MFA:** Argon2id (`argon2-cffi`), RFC 6238 TOTP (`pyotp`) with step-replay prevention, 10 single-use hashed recovery codes.
- **At-rest encryption:** HKDF-derived Fernet AEAD (`cryptography`) for TOTP secrets, webhook URLs, and optional signing secrets; hashed machine-scoped host keys.
- **Webhook defense:** Generic HTTPS JSON signed with HMAC-SHA256 (`X-ASOF-Signature-256`). DNS-pinned SSRF check unconditionally blocks loopback/link-local/metadata ranges and blocks RFC 1918 private ranges unless `ASOF_ALLOW_PRIVATE_WEBHOOKS=true`.
- **Web hardening:** SHA-256 CSP for theme init, `HttpOnly`/`SameSite=Lax` cookies, CSRF tokens, `X-Frame-Options: DENY`, `nosniff`, `Cache-Control: no-store`.
- **Container & CI:** Non-root UID/GID `10001`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `--workers 1`, loopback port `127.0.0.1:8000`. CI runs `check_public_hygiene.py`, `pytest`, `pip-audit`, CycloneDX SBOM, and container smoke check.

</details>

## FAQ

**Does the dashboard auto-poll?**
No. `dashboard.js` has no polling loop; reload the page or click retry for fresh data.

**Are Slack or Discord formats supported?**
No. Only generic HMAC-SHA256 HTTPS JSON webhooks are emitted. Use a relay if a chat platform requires custom schemas.

**Why `--workers 1`?**
SQLite WAL supports one writer at a time; a single worker avoids cross-process lock contention.

**How is the CLI invoked?**
Use `asof-host-ctl` or `python3 -m asof_host_ctl.cli` — never bare `cli.py`.

## Contributing

1. Fork and branch.
2. Run `uv sync --locked --extra dev`, `uv run python scripts/check_public_hygiene.py`, and `uv run pytest -v --strict-markers -rs tests/`.
3. Open a pull request.

## License & Security

[MIT License](LICENSE). Report vulnerabilities privately via **GitHub Security Advisories** as the primary contact; see [SECURITY.md](SECURITY.md) for scope, retention, and response targets.

<!-- readme-craft:style=product-gallery palette=warm-obsidian-gold layout=instrument-deck-gallery diagram=layer-stack-plus-sequence -->
