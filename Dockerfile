FROM ghcr.io/astral-sh/uv:0.5.14 AS uv_bin

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    PATH="/app/.venv/bin:${PATH}" \
    ASOF_DB_PATH="/data/asof_monitor.db" \
    ASOF_ENV="production"

COPY --from=uv_bin /uv /uvx /bin/

WORKDIR /app

# Install locked runtime dependencies first for layer caching.
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project

# Copy application source and install package + asof-host-ctl non-editably.
COPY src/ ./src/
RUN uv sync --locked --no-dev --no-editable

# Create unprivileged runtime user and isolated data directory outside /static/.
RUN groupadd --gid 10001 asof \
    && useradd --uid 10001 --gid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin --no-create-home asof \
    && mkdir -p /data \
    && chown 10001:10001 /data \
    && chmod 0700 /data

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3); sys.exit(0 if r.status == 200 else 1)"]

CMD ["uvicorn", "--factory", "asof_monitor.main:create_app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
