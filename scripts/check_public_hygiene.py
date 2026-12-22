#!/usr/bin/env python3
"""Public repository hygiene scanner for ASOF Monitor.

Exits non-zero if disallowed generic internal-reference patterns, live secret
patterns, disallowed palette tokens, inline HTML styles/event handlers, or
entries from an optional external private denylist are found. Findings are
reported strictly as ``relative/path:line:rule_id`` without echoing matched
values or denylist patterns.
"""

from __future__ import annotations

import argparse
import errno
import os
import re
import stat
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "__pycache__",
        ".pytest_cache",
        "node_modules",
    }
)

SKIP_SUFFIXES = frozenset(
    {
        ".woff2",
        ".woff",
        ".ttf",
        ".otf",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".zip",
        ".gz",
        ".pyc",
        ".pyo",
        ".db",
        ".db-wal",
        ".db-shm",
        ".db-journal",
    }
)

SKIP_FILES = frozenset(
    {
        "uv.lock",
        ".env",
        ".secret_key",
        ".DS_Store",
    }
)

SELF_SKIP_RELPATHS = frozenset(
    {
        "scripts/check_public_hygiene.py",
        "tests/test_public_hygiene.py",
    }
)

DENYLIST_ENV_VAR = "ASOF_HYGIENE_DENYLIST_FILE"
DENYLIST_RULE_ID = "PRIVATE_DENYLIST_MATCH"


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    pattern: re.Pattern[str]
    validator: str | None = None


@dataclass(frozen=True, slots=True)
class Finding:
    rel_path: str
    line_no: int
    rule_id: str

    def format(self) -> str:
        return f"{self.rel_path}:{self.line_no}:{self.rule_id}"


# Generic internal/secret rules applied strictly to non-test files.
STRICT_RULES: tuple[Rule, ...] = (
    Rule(
        "INTERNAL_CGNAT_IP",
        re.compile(r"(?<![\d.])100\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])"),
        validator="cgnat_ipv4",
    ),
    Rule("INTERNAL_TZ_SGT", re.compile(r"\bSGT\b", re.IGNORECASE)),
    Rule("INTERNAL_USER_PATH", re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+(?:/|\b)")),
    Rule("INTERNAL_ENV_KEY", re.compile(r"ASOF_HOST_KEY", re.IGNORECASE)),
    Rule("INTERNAL_DOC_REF", re.compile(r"DESIGN\.md", re.IGNORECASE)),
    Rule("INTERNAL_REQ_ID", re.compile(r"\bREQ-\d+\b", re.IGNORECASE)),
    Rule(
        "LIVE_SECRET_ASOF_KEY",
        re.compile(r"asof_hk_[A-Za-z0-9]{12}_[A-Za-z0-9_-]{43}"),
    ),
    Rule(
        "LIVE_SECRET_PRIVATE_KEY",
        re.compile(
            r"BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY|BEGIN PGP PRIVATE KEY BLOCK"
        ),
    ),
    Rule(
        "LIVE_SECRET_GH_TOKEN",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+)"),
    ),
    Rule("LIVE_SECRET_SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]+")),
    Rule("LIVE_SECRET_SLACK_WEBHOOK", re.compile(r"hooks\.slack\.com/services/")),
)

# Reduced rule set for tests/ so legitimate SSRF vectors (e.g. 100.64.0.1),
# timezone negative assertions, and synthetic API key mocks do not false-positive.
TEST_RULES: tuple[Rule, ...] = tuple(
    r
    for r in STRICT_RULES
    if r.rule_id
    in {
        "INTERNAL_USER_PATH",
        "LIVE_SECRET_PRIVATE_KEY",
        "LIVE_SECRET_GH_TOKEN",
        "LIVE_SECRET_SLACK_TOKEN",
        "LIVE_SECRET_SLACK_WEBHOOK",
    }
)

SRC_PALETTE_RULES: tuple[Rule, ...] = (
    Rule(
        "PALETTE_PINK_ROSE_HEX",
        re.compile(r"(?:#FB7185|#F43F5E|#EC4899)(?:[0-9A-Fa-f]{2})?(?![0-9A-Fa-f])", re.IGNORECASE),
    ),
    Rule(
        "PALETTE_PINK_ROSE_TOKEN",
        re.compile(r"\b(?:rose|pink)-", re.IGNORECASE),
    ),
)

TEMPLATE_INLINE_RULES: tuple[Rule, ...] = (
    Rule("HTML_INLINE_STYLE", re.compile(r"(?<![\w-])style\s*=", re.IGNORECASE)),
    Rule("HTML_INLINE_HANDLER", re.compile(r"(?<![\w-])on[a-z]+\s*=", re.IGNORECASE)),
)


def _match_is_valid(rule: Rule, match: re.Match[str], line: str) -> bool:
    if rule.validator == "cgnat_ipv4":
        octet1, octet2, octet3 = (int(group) for group in match.groups())
        if not (64 <= octet1 <= 127 and 0 <= octet2 <= 255 and 0 <= octet3 <= 255):
            return False
        # Allow the exact RFC 6598 CIDR network literal used for SSRF blocking.
        if (
            match.group(0) == "100.64.0.0"
            and line[match.end() : match.end() + 3] == "/10"
            and (match.end() + 3 == len(line) or not line[match.end() + 3].isdigit())
        ):
            return False
    return True


def _rules_for_relpath(rel_posix: str, extra_rules: tuple[Rule, ...] = ()) -> tuple[Rule, ...]:
    if rel_posix.startswith("tests/"):
        rules = list(TEST_RULES)
    else:
        rules = list(STRICT_RULES)
        if rel_posix.startswith("src/"):
            rules.extend(SRC_PALETTE_RULES)
        if rel_posix.startswith("src/asof_monitor/templates/") and rel_posix.endswith(".html"):
            rules.extend(TEMPLATE_INLINE_RULES)
    if extra_rules:
        rules.extend(extra_rules)
    return tuple(rules)


def _open_regular_bytes(file_path: Path) -> bytes | None:
    """Open a regular non-symlink file safely and return its bytes, or None if non-regular."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(file_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return None
        handle = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with handle:
        return handle.read()


def load_denylist(denylist_path: Path) -> tuple[Rule, ...]:
    """Load case-insensitive literal or ``re:`` regex rules from an external regular file.

    Refuses symlinks and non-regular files. Error messages never echo pattern text.
    """
    try:
        st = os.lstat(denylist_path)
    except OSError as exc:
        raise ValueError(f"Cannot stat denylist file: {denylist_path} ({exc.strerror or exc})") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Denylist file must not be a symlink: {denylist_path}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Denylist file must be a regular file: {denylist_path}")

    try:
        raw = _open_regular_bytes(denylist_path)
    except OSError as exc:
        raise ValueError(f"Cannot read denylist file: {denylist_path} ({exc.strerror or exc})") from exc
    if raw is None:
        raise ValueError(f"Denylist file must be a regular file: {denylist_path}")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Denylist file must be valid UTF-8: {denylist_path}") from exc

    rules: list[Rule] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        entry = raw_line.strip()
        if not entry or entry.startswith("#"):
            continue
        if entry.startswith("re:"):
            expr = entry[3:]
            if not expr:
                raise ValueError(f"Empty regex in denylist file at line {line_no}.")
            try:
                compiled = re.compile(expr, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"Invalid regex in denylist file at line {line_no}.") from exc
        else:
            compiled = re.compile(re.escape(entry), re.IGNORECASE)
        rules.append(Rule(DENYLIST_RULE_ID, compiled))
    return tuple(rules)


def _iter_repo_files(root: Path, *, include_self: bool = False) -> Iterable[tuple[Path, str]]:
    for dirpath, dirnames, filenames in os.walk(root):
        current_dir = Path(dirpath)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in SKIP_DIRS and not (current_dir == root and d == "data")
        )
        for filename in sorted(filenames):
            if filename in SKIP_FILES:
                continue
            file_path = current_dir / filename
            if file_path.suffix.lower() in SKIP_SUFFIXES:
                continue
            rel_posix = file_path.relative_to(root).as_posix()
            if not include_self and rel_posix in SELF_SKIP_RELPATHS:
                continue
            try:
                st = os.lstat(file_path)
            except OSError as exc:
                print(
                    f"WARNING: Skipping unreadable path {rel_posix}: {exc.strerror or exc}",
                    file=sys.stderr,
                )
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
            yield file_path, rel_posix


def _read_regular_text(file_path: Path, rel_posix: str) -> str | None:
    try:
        raw = _open_regular_bytes(file_path)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None
        print(
            f"WARNING: Skipping unreadable file {rel_posix}: {exc.strerror or exc}",
            file=sys.stderr,
        )
        return None
    if raw is None or b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        print(f"WARNING: Skipping non-UTF-8 file {rel_posix}.", file=sys.stderr)
        return None


def scan_repo(
    root: Path,
    *,
    include_self: bool = False,
    extra_rules: Iterable[Rule] = (),
) -> list[Finding]:
    """Scan ``root`` and return sorted hygiene findings without matched secret text."""
    extra_tuple = tuple(extra_rules)
    findings: list[Finding] = []
    for file_path, rel_posix in _iter_repo_files(root, include_self=include_self):
        content = _read_regular_text(file_path, rel_posix)
        if content is None:
            continue
        rules = _rules_for_relpath(rel_posix, extra_tuple)

        for line_no, line in enumerate(content.splitlines(), start=1):
            seen_rule_ids: set[str] = set()
            for rule in rules:
                if rule.rule_id in seen_rule_ids:
                    continue
                for match in rule.pattern.finditer(line):
                    if _match_is_valid(rule, match, line):
                        findings.append(Finding(rel_posix, line_no, rule.rule_id))
                        seen_rule_ids.add(rule.rule_id)
                        break

    findings.sort(key=lambda item: (item.rel_path, item.line_no, item.rule_id))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check repository public hygiene rules.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory to scan.",
    )
    parser.add_argument(
        "--include-self",
        action="store_true",
        help="Also scan the hygiene scanner and its test file.",
    )
    parser.add_argument(
        "--denylist-file",
        type=Path,
        default=None,
        help=(
            "Optional external regular file with one case-insensitive literal or "
            "'re:<pattern>' regex per non-comment line "
            f"(defaults to ${DENYLIST_ENV_VAR} if set)."
        ),
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    if not root.is_dir():
        print(f"ERROR: Root directory does not exist: {root}", file=sys.stderr)
        return 2

    denylist_path = args.denylist_file
    if denylist_path is None:
        env_value = os.environ.get(DENYLIST_ENV_VAR, "").strip()
        if env_value:
            denylist_path = Path(env_value)

    extra_rules: tuple[Rule, ...] = ()
    if denylist_path is not None:
        try:
            extra_rules = load_denylist(denylist_path)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    findings = scan_repo(root, include_self=args.include_self, extra_rules=extra_rules)
    if findings:
        for finding in findings:
            print(finding.format())
        print(f"Public hygiene check failed: {len(findings)} finding(s).", file=sys.stderr)
        return 1

    print("Public hygiene check passed: 0 findings.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
