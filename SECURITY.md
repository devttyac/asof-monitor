# Security Policy

## Scope

ASOF Monitor is a self-hosted, strictly deterministic observability monitor for scheduled jobs.
It performs zero LLM, RAG, embedding, or autonomous agent calls. All health checks, alerting,
authentication, and ingestion routes operate on deterministic rules and local SQLite state.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |
| < 0.1.0 | No        |

## Reporting a Vulnerability

Please do not open public GitHub issues for security vulnerabilities.

Instead, report suspected vulnerabilities privately via **GitHub Security Advisories** on the
repository (Security -> Advisories -> Report a vulnerability), or contact the maintainer team at
the placeholder security mailbox: `security@example.invalid` (replace with your deployment's
security contact when publishing a fork).

Please include:
- A concise summary of the issue and affected component or route.
- Reproduction steps or a minimal proof of concept.
- Expected impact and any suggested mitigation.

Response targets:
- Acknowledgement within 5 business days.
- Initial triage assessment within 14 business days.
- Coordinated disclosure after a fix is available.

## Privacy and Data Retention (PDPA / GDPR)

ASOF Monitor minimizes retained personal data and automatically prunes historical records on a
rolling schedule:

- **Job run history:** retained for 30 days by default (`ASOF_RUN_RETENTION_DAYS=30`).
- **Audit log entries and client IPs:** retained for 90 days by default (`ASOF_AUDIT_RETENTION_DAYS=90`).
- **Expired sessions:** purged within 24 hours of expiry.

Configure `ASOF_TRUSTED_PROXY_IPS` explicitly if deploying behind a reverse proxy so client IP
logging only honors `X-Forwarded-For` from trusted proxy addresses.

## Security Controls Summary (NIST SSDF / OWASP ASVS)

- **Password hashing:** Argon2id via `argon2-cffi`.
- **Multi-factor authentication:** RFC 6238 TOTP (`pyotp`) with step-replay prevention and hashed
  single-use recovery codes.
- **Secrets at rest:** HKDF-derived Fernet AEAD (`cryptography`) with purpose-separated keys for
  TOTP secrets, webhook URLs, and webhook signing secrets.
- **Host ingestion keys:** Generated with high entropy, hashed at rest, prefix-scoped, and
  configurable rotation warnings (`ASOF_KEY_ROTATION_WARN_DAYS`).
- **Outbound webhook SSRF defense:** DNS-pinned URL validation blocking loopback, private,
  link-local, and non-global targets by default (`ASOF_ALLOW_PRIVATE_WEBHOOKS=false`).
- **Web hardening:** Strict Content Security Policy with a SHA-256 hash for the pre-paint theme
  script, `HttpOnly`/`SameSite=Lax` session cookies, CSRF tokens on state-changing routes,
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store` on
  sensitive routes.
- **Container & runtime isolation:** Non-root user (`UID 10001`, `GID 10001`), single-worker
  execution (`--workers 1`) for safe SQLite WAL writes, read-only root filesystem, `cap_drop: [ALL]`,
  `no-new-privileges:true`, and loopback-only default port binding (`127.0.0.1:8000:8000`).
- **CLI key custody:** The `asof-host-ctl` client stores and expects API key files with restrictive
  `0600` permissions rather than accepting secrets on command-line arguments.

## Automated Supply-Chain & Hygiene Checks

Continuous integration runs:
- Public hygiene scanning (`scripts/check_public_hygiene.py`) for internal identifiers, private
  paths, leaked secrets, disallowed palette tokens, and inline template handlers.
- Full test suite execution (`pytest --strict-markers`).
- Locked dependency vulnerability auditing (`pip-audit`).
- CycloneDX SBOM artifact generation (`sbom.cdx.json`).
