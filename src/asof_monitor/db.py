"""SQLite WAL database manager with strict path guards and retention pruning."""

from __future__ import annotations

import asyncio
import os
import sqlite3
import stat
import sys
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

__all__ = [
    "DatabaseBusyError",
    "DatabaseManager",
    "DatabasePathError",
]

_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")
_MACOS_SYSTEM_SYMLINKS = frozenset(
    {
        ("/var", "/private/var"),
        ("/tmp", "/private/tmp"),
        ("/etc", "/private/etc"),
    }
)
_SHARED_SYSTEM_DIRS = frozenset(
    {
        "/",
        "/tmp",
        "/private/tmp",
        "/var",
        "/private/var",
        "/var/tmp",
        "/private/var/tmp",
        "/var/folders",
        "/private/var/folders",
        "/etc",
        "/private/etc",
    }
)


class DatabaseBusyError(RuntimeError):
    """Raised when SQLite reports a lock or busy condition (maps to HTTP 503)."""


class DatabasePathError(ValueError):
    """Raised when a database path violates symlink, file-type, or static-dir guards."""


def _is_busy_error(exc: sqlite3.OperationalError) -> bool:
    message = str(exc).lower()
    return "locked" in message or "busy" in message


def _is_within(candidate: str, root: str) -> bool:
    """Return True if ``candidate`` equals ``root`` or is strictly inside ``root``."""
    cand_norm = os.path.normpath(candidate)
    root_norm = os.path.normpath(root)
    try:
        return os.path.commonpath([cand_norm, root_norm]) == root_norm
    except ValueError:
        return False


def _utc_now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _split_sql_statements(sql: str) -> list[str]:
    """Split a SQL script into individual statements without breaking quotes/comments."""
    statements: list[str] = []
    buf: list[str] = []
    i = 0
    length = len(sql)
    in_single = False
    in_double = False
    in_line_comment = False
    in_block_comment = False

    while i < length:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < length else ""

        if in_line_comment:
            buf.append(ch)
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue

        if in_block_comment:
            buf.append(ch)
            if ch == "*" and nxt == "/":
                buf.append(nxt)
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue

        if in_single:
            buf.append(ch)
            if ch == "'":
                if nxt == "'":
                    buf.append(nxt)
                    i += 2
                    continue
                in_single = False
            i += 1
            continue

        if in_double:
            buf.append(ch)
            if ch == '"':
                if nxt == '"':
                    buf.append(nxt)
                    i += 2
                    continue
                in_double = False
            i += 1
            continue

        if ch == "-" and nxt == "-":
            buf.append(ch)
            buf.append(nxt)
            in_line_comment = True
            i += 2
            continue

        if ch == "/" and nxt == "*":
            buf.append(ch)
            buf.append(nxt)
            in_block_comment = True
            i += 2
            continue

        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue

        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue

        if ch == ";":
            stmt = "".join(buf).strip()
            if stmt:
                statements.append(stmt)
            buf = []
            i += 1
            continue

        buf.append(ch)
        i += 1

    trailing = "".join(buf).strip()
    if trailing:
        statements.append(trailing)
    return statements


def _validate_positive_int(value: int, *, name: str, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}, got {value!r}")
    return value


def _is_macos_system_symlink(path_str: str) -> bool:
    if sys.platform != "darwin":
        return False
    norm = os.path.normpath(path_str)
    return (norm, os.path.realpath(norm)) in _MACOS_SYSTEM_SYMLINKS


def _is_shared_directory(path_str: str, st: os.stat_result) -> bool:
    if st.st_mode & stat.S_ISVTX:
        return True
    norm = os.path.normpath(path_str)
    real = os.path.realpath(path_str)
    if norm in _SHARED_SYSTEM_DIRS or real in _SHARED_SYSTEM_DIRS:
        return True
    tmpdir = os.environ.get("TMPDIR")
    if tmpdir:
        tmpdir_norm = os.path.normpath(tmpdir)
        tmpdir_real = os.path.realpath(tmpdir)
        if norm == tmpdir_norm or real == tmpdir_real:
            return True
    return False


def _ensure_dir_mode_0700(dir_path: str) -> None:
    """Ensure ``dir_path`` is a real directory and tighten to 0o700 if owned and non-shared."""
    target = dir_path
    if _is_macos_system_symlink(dir_path):
        target = os.path.realpath(dir_path)
        if target not in _SHARED_SYSTEM_DIRS:
            raise DatabasePathError(
                f"Refusing non-shared macOS symlink target '{target}' for '{dir_path}'."
            )

    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        raise DatabasePathError(
            f"Refusing database parent directory '{dir_path}': {exc}"
        ) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise DatabasePathError(
                f"Database parent path '{dir_path}' is not a directory."
            )
        if st.st_uid == os.getuid() and not _is_shared_directory(target, st):
            if stat.S_IMODE(st.st_mode) != 0o700:
                os.fchmod(fd, 0o700)
    finally:
        os.close(fd)


def _tighten_regular_file_0600(file_path: str, *, required: bool) -> None:
    """Verify ``file_path`` is a regular non-symlink file and set mode 0o600."""
    try:
        st = os.lstat(file_path)
    except FileNotFoundError:
        if required:
            raise DatabasePathError(f"Database file '{file_path}' disappeared.")
        return

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise DatabasePathError(
            f"Refusing non-regular or symlinked database file '{file_path}'."
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(file_path, flags)
    except OSError as exc:
        raise DatabasePathError(
            f"Failed to safely open database file '{file_path}': {exc}"
        ) from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise DatabasePathError(
                f"Refusing non-regular database file '{file_path}'."
            )
        if fst.st_uid == os.getuid() and stat.S_IMODE(fst.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


class DatabaseManager:
    """Manages SQLite WAL connections, migrations, path security, and retention pruning."""

    def __init__(
        self,
        db_path: Path,
        *,
        run_retention_days: int = 30,
        audit_retention_days: int = 90,
        busy_timeout_ms: int = 5000,
        migrations_dir: Path | None = None,
        static_dir: Path | None = None,
    ) -> None:
        self._package_dir = Path(__file__).resolve().parent
        self._db_path = Path(os.path.abspath(os.fspath(db_path)))
        self._run_retention_days = _validate_positive_int(
            run_retention_days, name="run_retention_days", minimum=1
        )
        self._audit_retention_days = _validate_positive_int(
            audit_retention_days, name="audit_retention_days", minimum=1
        )
        self._busy_timeout_ms = _validate_positive_int(
            busy_timeout_ms, name="busy_timeout_ms", minimum=0
        )
        self._migrations_dir = (
            Path(os.path.abspath(os.fspath(migrations_dir)))
            if migrations_dir is not None
            else self._package_dir / "migrations"
        )
        self._static_dir = (
            Path(os.path.abspath(os.fspath(static_dir)))
            if static_dir is not None
            else self._package_dir / "static"
        )
        self._write_lock = asyncio.Lock()

    @property
    def db_path(self) -> Path:
        """Return the normalized absolute path to the SQLite database file."""
        return self._db_path

    def _sidecar_paths(self) -> tuple[str, ...]:
        base = os.fspath(self._db_path)
        return tuple(f"{base}{suffix}" for suffix in _SIDECAR_SUFFIXES)

    def _check_not_in_static_dir(self, candidate: str) -> None:
        lexical_cand = os.path.normpath(os.path.abspath(candidate))
        real_cand = os.path.realpath(lexical_cand)

        lexical_static = os.path.normpath(os.path.abspath(os.fspath(self._static_dir)))
        real_static = os.path.realpath(lexical_static)

        if _is_within(lexical_cand, lexical_static) or _is_within(
            real_cand, real_static
        ):
            raise DatabasePathError(
                f"Refusing database path inside static directory: '{candidate}'"
            )

        if _is_within(lexical_cand, "/static") or _is_within(real_cand, "/static"):
            raise DatabasePathError(
                f"Refusing database path under '/static/': '{candidate}'"
            )

        pkg_lexical = os.path.normpath(os.fspath(self._package_dir))
        pkg_real = os.path.realpath(pkg_lexical)
        for root, target in ((pkg_lexical, lexical_cand), (pkg_real, real_cand)):
            if _is_within(target, root):
                rel = os.path.relpath(target, root)
                if "static" in Path(rel).parts:
                    raise DatabasePathError(
                        f"Refusing database path inside package static subtree: '{candidate}'"
                    )

    def _check_ancestors_no_symlinks(self, parent_dir: str) -> list[str]:
        """Verify all existing ancestors are non-symlink directories; return missing tail."""
        parts: list[str] = []
        current = os.path.normpath(parent_dir)
        while True:
            parts.append(current)
            nxt = os.path.dirname(current)
            if nxt == current:
                break
            current = nxt
        parts.reverse()

        missing: list[str] = []
        seen_missing = False
        for segment in parts:
            if seen_missing:
                missing.append(segment)
                continue
            try:
                st = os.lstat(segment)
            except FileNotFoundError:
                seen_missing = True
                missing.append(segment)
                continue
            if stat.S_ISLNK(st.st_mode):
                if _is_macos_system_symlink(segment):
                    continue
                raise DatabasePathError(
                    f"Refusing symlink in database path: '{segment}'"
                )
            if not stat.S_ISDIR(st.st_mode):
                raise DatabasePathError(
                    f"Database parent path segment is not a directory: '{segment}'"
                )
        return missing

    def _validate_target_files(self) -> None:
        db_str = os.fspath(self._db_path)
        self._check_not_in_static_dir(db_str)

        try:
            st = os.lstat(db_str)
        except FileNotFoundError:
            pass
        else:
            if stat.S_ISLNK(st.st_mode):
                raise DatabasePathError(f"Refusing symlinked database file: '{db_str}'")
            if not stat.S_ISREG(st.st_mode):
                raise DatabasePathError(
                    f"Refusing non-regular database path: '{db_str}'"
                )

        for sidecar in self._sidecar_paths():
            self._check_not_in_static_dir(sidecar)
            try:
                sst = os.lstat(sidecar)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(sst.st_mode):
                raise DatabasePathError(
                    f"Refusing symlinked SQLite sidecar file: '{sidecar}'"
                )
            if not stat.S_ISREG(sst.st_mode):
                raise DatabasePathError(
                    f"Refusing non-regular SQLite sidecar file: '{sidecar}'"
                )

    def _validate_db_path(self, *, create_parent: bool) -> None:
        db_str = os.fspath(self._db_path)
        parent_str = os.fspath(self._db_path.parent)

        if not db_str or db_str.endswith(os.sep):
            raise DatabasePathError(f"Invalid database file path: '{db_str}'")

        self._check_not_in_static_dir(db_str)
        missing = self._check_ancestors_no_symlinks(parent_str)

        if missing:
            if not create_parent:
                self._validate_target_files()
                raise DatabasePathError(
                    f"Database parent directory does not exist: '{parent_str}'"
                )
            for seg in missing:
                try:
                    os.mkdir(seg, 0o700)
                except FileExistsError:
                    pass
                st = os.lstat(seg)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                    raise DatabasePathError(
                        f"Refusing non-directory or symlinked path created at '{seg}'"
                    )
                _ensure_dir_mode_0700(seg)
        else:
            _ensure_dir_mode_0700(parent_str)

        self._validate_target_files()

    def _ensure_db_file_exists_0600(self) -> None:
        db_str = os.fspath(self._db_path)
        try:
            os.lstat(db_str)
        except FileNotFoundError:
            flags = (
                os.O_RDWR
                | os.O_CREAT
                | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0)
            )
            try:
                fd = os.open(db_str, flags, 0o600)
            except FileExistsError:
                pass
            except OSError as exc:
                raise DatabasePathError(
                    f"Failed to create database file '{db_str}': {exc}"
                ) from exc
            else:
                try:
                    os.fchmod(fd, 0o600)
                finally:
                    os.close(fd)
        _tighten_regular_file_0600(db_str, required=True)

    def _tighten_db_file_modes(self) -> None:
        _tighten_regular_file_0600(os.fspath(self._db_path), required=True)
        for sidecar in self._sidecar_paths():
            _tighten_regular_file_0600(sidecar, required=False)

    def _apply_write_pragmas(
        self, conn: sqlite3.Connection, *, enable_wal: bool
    ) -> None:
        if enable_wal:
            conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute(f"PRAGMA busy_timeout = {self._busy_timeout_ms};")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA synchronous = NORMAL;")

    def _open_write_connection(self, *, enable_wal: bool = False) -> sqlite3.Connection:
        self._validate_db_path(create_parent=True)
        self._ensure_db_file_exists_0600()
        try:
            conn = sqlite3.connect(
                os.fspath(self._db_path),
                timeout=self._busy_timeout_ms / 1000.0,
                isolation_level=None,
            )
            try:
                conn.row_factory = sqlite3.Row
                self._apply_write_pragmas(conn, enable_wal=enable_wal)
            except BaseException:
                conn.close()
                raise
            return conn
        except sqlite3.OperationalError as exc:
            if _is_busy_error(exc):
                raise DatabaseBusyError(str(exc)) from exc
            raise

    def init_db(self) -> list[str]:
        """Initialize the database, configure WAL mode, and apply pending migrations."""
        if not self._migrations_dir.exists() or not self._migrations_dir.is_dir():
            raise FileNotFoundError(
                f"Migrations directory does not exist: '{self._migrations_dir}'"
            )

        conn = self._open_write_connection(enable_wal=True)
        applied_now: list[str] = []
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version TEXT PRIMARY KEY,
                    applied_at TEXT NOT NULL
                )
                """
            )
            rows = conn.execute("SELECT version FROM schema_migrations").fetchall()
            already_applied = {str(row["version"]) for row in rows}
            conn.execute("COMMIT;")

            for migration_file in sorted(self._migrations_dir.glob("*.sql")):
                st = os.lstat(migration_file)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    raise DatabasePathError(
                        f"Refusing non-regular or symlinked migration file: '{migration_file}'"
                    )
                version = migration_file.stem
                if version in already_applied:
                    continue

                sql_text = migration_file.read_text(encoding="utf-8")
                statements = _split_sql_statements(sql_text)
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    existing = conn.execute(
                        "SELECT 1 FROM schema_migrations WHERE version = ?",
                        (version,),
                    ).fetchone()
                    if existing is not None:
                        conn.execute("COMMIT;")
                        continue
                    for statement in statements:
                        conn.execute(statement)
                    conn.execute(
                        "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                        (version, _format_utc_iso(datetime.now(timezone.utc))),
                    )
                    conn.execute("COMMIT;")
                except Exception:
                    if conn.in_transaction:
                        try:
                            conn.execute("ROLLBACK;")
                        except sqlite3.Error:
                            pass
                    raise
                applied_now.append(version)
        except sqlite3.OperationalError as exc:
            if _is_busy_error(exc):
                raise DatabaseBusyError(str(exc)) from exc
            raise
        finally:
            conn.close()

        self._tighten_db_file_modes()
        return applied_now

    @contextmanager
    def read_conn(self) -> Iterator[sqlite3.Connection]:
        """Yield a read-only SQLite connection with ``query_only = ON``."""
        self._validate_db_path(create_parent=False)
        uri = f"{self._db_path.as_uri()}?mode=ro"
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(
                uri,
                uri=True,
                timeout=self._busy_timeout_ms / 1000.0,
            )
            conn.row_factory = sqlite3.Row
            conn.execute(f"PRAGMA busy_timeout = {self._busy_timeout_ms};")
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA query_only = ON;")
            yield conn
        except sqlite3.OperationalError as exc:
            if _is_busy_error(exc):
                raise DatabaseBusyError(str(exc)) from exc
            raise
        finally:
            if conn is not None:
                conn.close()

    @asynccontextmanager
    async def write_tx(self) -> AsyncIterator[sqlite3.Connection]:
        """Acquire the process write lock and yield a connection inside ``BEGIN IMMEDIATE``."""
        async with self._write_lock:
            conn = self._open_write_connection(enable_wal=False)
            try:
                conn.execute("BEGIN IMMEDIATE;")
            except sqlite3.OperationalError as exc:
                conn.close()
                if _is_busy_error(exc):
                    raise DatabaseBusyError(str(exc)) from exc
                raise
            except Exception:
                conn.close()
                raise

            try:
                yield conn
                if conn.in_transaction:
                    conn.execute("COMMIT;")
            except sqlite3.OperationalError as exc:
                if conn.in_transaction:
                    try:
                        conn.execute("ROLLBACK;")
                    except sqlite3.Error:
                        pass
                if _is_busy_error(exc):
                    raise DatabaseBusyError(str(exc)) from exc
                raise
            except BaseException:
                if conn.in_transaction:
                    try:
                        conn.execute("ROLLBACK;")
                    except sqlite3.Error:
                        pass
                raise
            finally:
                conn.close()
                try:
                    self._tighten_db_file_modes()
                except DatabasePathError:
                    raise

    def prune_retention_data(self, *, now: datetime | None = None) -> dict[str, int]:
        """Delete stale runs/sessions/rate-limit buckets and redact aged audit IPs."""
        ref_now = _utc_now(now)
        run_cutoff = _format_utc_iso(ref_now - timedelta(days=self._run_retention_days))
        audit_cutoff = _format_utc_iso(
            ref_now - timedelta(days=self._audit_retention_days)
        )
        session_cutoff = _format_utc_iso(ref_now - timedelta(hours=24))
        bucket_cutoff = int(ref_now.timestamp()) - 86400

        self._validate_db_path(create_parent=False)
        _tighten_regular_file_0600(os.fspath(self._db_path), required=True)
        uri = f"{self._db_path.as_uri()}?mode=rw"
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(
                uri,
                uri=True,
                timeout=self._busy_timeout_ms / 1000.0,
                isolation_level=None,
            )
            conn.row_factory = sqlite3.Row
            self._apply_write_pragmas(conn, enable_wal=False)
            conn.execute("BEGIN IMMEDIATE;")

            runs_cur = conn.execute(
                "DELETE FROM runs WHERE julianday(recorded_at) < julianday(?)",
                (run_cutoff,),
            )
            audit_cur = conn.execute(
                """
                UPDATE audit_logs
                SET client_ip = NULL
                WHERE client_ip IS NOT NULL
                  AND julianday(created_at) < julianday(?)
                """,
                (audit_cutoff,),
            )
            sessions_cur = conn.execute(
                "DELETE FROM sessions WHERE julianday(expires_at) < julianday(?)",
                (session_cutoff,),
            )
            buckets_cur = conn.execute(
                "DELETE FROM rate_limit_buckets WHERE window_start < ?",
                (bucket_cutoff,),
            )

            conn.execute("COMMIT;")
            result = {
                "runs_deleted": runs_cur.rowcount,
                "audit_ips_redacted": audit_cur.rowcount,
                "sessions_deleted": sessions_cur.rowcount,
                "rate_buckets_deleted": buckets_cur.rowcount,
            }
        except sqlite3.OperationalError as exc:
            if conn is not None and conn.in_transaction:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            if _is_busy_error(exc):
                raise DatabaseBusyError(str(exc)) from exc
            raise
        except BaseException:
            if conn is not None and conn.in_transaction:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            raise
        finally:
            if conn is not None:
                conn.close()

        self._tighten_db_file_modes()
        return result
