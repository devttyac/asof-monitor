PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);

-- RBAC-ready role & user tables (D-1: single Admin via /setup in v1.0)
CREATE TABLE IF NOT EXISTS roles (
    id TEXT PRIMARY KEY,              -- 'admin', 'operator' (reserved for post-v1.0)
    description TEXT NOT NULL
);

INSERT OR IGNORE INTO roles (id, description) VALUES
    ('admin', 'Full operational and security administrator'),
    ('operator', 'Read/triage operator (reserved for post-v1.0 multi-user UI)');

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,      -- Argon2id PHC string (argon2-cffi)
    role_id TEXT NOT NULL REFERENCES roles(id),
    mfa_enabled INTEGER NOT NULL DEFAULT 0 CHECK (mfa_enabled IN (0, 1)),
    totp_secret_enc TEXT,             -- AEAD encrypted RFC 6238 base32 seed (D6-I-01)
    last_used_totp_step INTEGER,      -- Replay prevention counter (D3-I-02)
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

-- Server-stored revocable sessions (D3-I-01)
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,              -- SHA-256 hex digest of raw 256-bit cookie token
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,         -- 256-bit hex synchronizer token
    auth_stage TEXT NOT NULL CHECK (auth_stage IN ('pending_mfa', 'authenticated')),
    ip_hash TEXT,                     -- Truncated/salted IP or redacted per retention policy
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS recovery_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,          -- HMAC-SHA256(ASOF_SECRET_KEY, normalized_code)
    used_at TEXT,                     -- NULL until single-use atomic consumption
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS host_api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT NOT NULL,
    key_prefix TEXT NOT NULL UNIQUE,  -- 12-char lookup prefix (asof_hk_<prefix>_...)
    key_hash TEXT NOT NULL,           -- HMAC-SHA256(ASOF_SECRET_KEY, raw_key)
    machine_scope TEXT,               -- NULL = instance-wide; or exact machine_slug (D3-I-03)
    created_by INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS machines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    machine_slug TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    os_info TEXT,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
    job_slug TEXT NOT NULL,
    display_name TEXT NOT NULL,
    schedule_expr TEXT NOT NULL,
    first_run_buffer_hrs INTEGER NOT NULL DEFAULT 24 CHECK (first_run_buffer_hrs >= 0),
    muted_until TEXT,
    is_paused INTEGER NOT NULL DEFAULT 0 CHECK (is_paused IN (0, 1)),
    created_at TEXT NOT NULL,
    UNIQUE (machine_id, job_slug)
);

CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('succeeded', 'failed', 'missed')),
    duration_ms INTEGER CHECK (duration_ms IS NULL OR duration_ms >= 0),
    summary TEXT,
    started_at TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    seen_at TEXT,
    seen_by INTEGER REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS discovered_candidates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
    job_slug TEXT NOT NULL,
    schedule_expr TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('waiting_review', 'already_monitored', 'dismissed')),
    first_detected_at TEXT NOT NULL,
    last_detected_at TEXT NOT NULL,
    UNIQUE (machine_id, job_slug)
);

CREATE TABLE IF NOT EXISTS alert_webhooks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT NOT NULL,
    url_enc TEXT NOT NULL,            -- AEAD encrypted webhook URL (D6-I-01)
    url_masked TEXT NOT NULL,         -- Safe display string e.g. https://hooks.example.com/***
    signing_secret_enc TEXT,          -- Optional AEAD encrypted HMAC secret (A-3)
    is_enabled INTEGER NOT NULL DEFAULT 1 CHECK (is_enabled IN (0, 1)),
    last_test_status INTEGER,
    last_test_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS instance_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1), -- Singleton row guard (D8-I-01)
    instance_name TEXT NOT NULL DEFAULT 'ASOF Monitor',
    display_timezone TEXT NOT NULL DEFAULT 'UTC',
    default_first_run_buffer_hrs INTEGER NOT NULL DEFAULT 24 CHECK (default_first_run_buffer_hrs >= 0),
    default_mute_hours INTEGER NOT NULL DEFAULT 8 CHECK (default_mute_hours >= 1),
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_user_id INTEGER REFERENCES users(id),
    event_type TEXT NOT NULL,
    target_ref TEXT,
    client_ip TEXT,                   -- Pruned per ASOF_AUDIT_RETENTION_DAYS (D6-I-01)
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rate_limit_buckets (
    bucket_key TEXT PRIMARY KEY,
    window_start INTEGER NOT NULL,
    attempt_count INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runs_job_recorded ON runs(job_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_candidates_state ON discovered_candidates(state, last_detected_at DESC);
