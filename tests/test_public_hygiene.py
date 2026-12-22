"""Public hygiene scanner, packaging, and settings validation tests."""

from __future__ import annotations

import importlib.util
import os
import re
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import yaml
from fastapi.testclient import TestClient

from asof_monitor import main
from asof_monitor.config import Settings
from asof_monitor.db import DatabaseManager
from asof_monitor.security import hash_password

REPO_ROOT = Path(__file__).resolve().parent.parent
SCANNER_PATH = REPO_ROOT / "scripts" / "check_public_hygiene.py"


def _load_scanner():
    spec = importlib.util.spec_from_file_location("check_public_hygiene", SCANNER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _extract_csrf(html_text: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    assert match is not None, "csrf_token input not found"
    return match.group(1)


def _seed_admin(db_path: Path, username: str, password: str) -> None:
    db = DatabaseManager(db_path, static_dir=REPO_ROOT / "src" / "asof_monitor" / "static")
    db.init_db()
    with closing(sqlite3.connect(str(db_path))) as conn:
        conn.execute(
            """
            INSERT INTO users (username, password_hash, role_id, mfa_enabled, is_active, created_at, updated_at)
            VALUES (?, ?, 'admin', 0, 1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')
            """,
            (username, hash_password(password)),
        )
        conn.commit()


def _read_display_timezone(db_path: Path) -> str | None:
    with closing(sqlite3.connect(str(db_path))) as conn:
        row = conn.execute("SELECT display_timezone FROM instance_settings WHERE id = 1").fetchone()
    return None if row is None else str(row[0])


def test_real_repo_passes_public_hygiene() -> None:
    proc = subprocess.run(
        [sys.executable, str(SCANNER_PATH), "--root", str(REPO_ROOT)],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "0 findings" in proc.stdout


def test_scanner_blocks_generic_internal_leaks(tmp_path: Path) -> None:
    scanner = _load_scanner()
    _write(
        tmp_path / "src" / "app.py",
        "\n".join(
            [
                f"HOST_IP = '{'100.' + '64.12.34'}'",
                f"REF = '{'DES' + 'IGN.md'}'",
                f"REQ = '{'REQ-' + '13'}'",
                f"MAC_PATH = '{'/Users/' + 'exampleuser/file'}'",
                f"LINUX_PATH = '{'/home/' + 'exampleuser/project'}'",
                f"ENV_KEY = '{'ASOF_HOST' + '_KEY'}'",
                f"TZ = '{'S' + 'GT'}'",
            ]
        ),
    )
    findings = scanner.scan_repo(tmp_path)
    rule_ids = {f.rule_id for f in findings}
    assert {
        "INTERNAL_CGNAT_IP",
        "INTERNAL_DOC_REF",
        "INTERNAL_REQ_ID",
        "INTERNAL_USER_PATH",
        "INTERNAL_ENV_KEY",
        "INTERNAL_TZ_SGT",
    }.issubset(rule_ids)
    # Confirm both macOS and Linux home path lines were flagged.
    user_path_lines = {f.line_no for f in findings if f.rule_id == "INTERNAL_USER_PATH"}
    assert user_path_lines == {4, 5}


def test_scanner_cgnat_range_and_cidr_boundary(tmp_path: Path) -> None:
    scanner = _load_scanner()
    _write(
        tmp_path / "docs" / "ips.txt",
        "\n".join(
            [
                "non_cgnat_low = 100.63.0.1",
                "non_cgnat_high = 100.128.0.1",
                "cgnat_low = 100.64.0.1",
                "cgnat_high = 100.127.255.254",
                "cidr_exact_eol = 100.64.0.0/10",
                "cidr_exact_punct = (100.64.0.0/10), ok",
                "cidr_boundary_bad = 100.64.0.0/100",
                "invalid_octet = 100.64.0.256",
            ]
        ),
    )
    findings = scanner.scan_repo(tmp_path)
    cgnat_lines = [f.line_no for f in findings if f.rule_id == "INTERNAL_CGNAT_IP"]
    assert cgnat_lines == [3, 4, 7]


def test_scanner_skips_only_root_data_dir(tmp_path: Path) -> None:
    scanner = _load_scanner()
    _write(tmp_path / "data" / "ignored.txt", "HOST = 100.64.1.2\n")
    _write(tmp_path / "src" / "data" / "leak.txt", "HOST = 100.64.1.2\n")
    findings = scanner.scan_repo(tmp_path)
    assert [(f.rel_path, f.line_no, f.rule_id) for f in findings] == [
        ("src/data/leak.txt", 1, "INTERNAL_CGNAT_IP")
    ]


def test_scanner_blocks_live_secret_patterns_without_echo(tmp_path: Path) -> None:
    fake_asof = "asof_hk_" + ("A" * 12) + "_" + ("B" * 43)
    gh_tokens = [
        "ghp_" + ("a" * 24),
        "gho_" + ("b" * 24),
        "ghu_" + ("c" * 24),
        "ghs_" + ("d" * 24),
        "ghr_" + ("e" * 24),
        "github_pat_" + ("f" * 24),
    ]
    priv_headers = [
        "-----BEGIN " + "PRIVATE KEY-----",
        "-----BEGIN " + "RSA PRIVATE KEY-----",
        "-----BEGIN " + "EC PRIVATE KEY-----",
        "-----BEGIN " + "DSA PRIVATE KEY-----",
        "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
        "-----BEGIN " + "ENCRYPTED PRIVATE KEY-----",
        "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----",
    ]
    fake_slack_tok = "xoxb-" + "12345-67890-abcdef"
    fake_slack_hook = "https://hooks.slack.com/" + "services/T00/B00/XXX"

    lines = [fake_asof, *gh_tokens, *priv_headers, fake_slack_tok, fake_slack_hook]
    _write(tmp_path / "notes.txt", "\n".join(lines))

    proc = subprocess.run(
        [sys.executable, str(SCANNER_PATH), "--root", str(tmp_path)],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode == 1
    combined = proc.stdout + proc.stderr

    assert "LIVE_SECRET_ASOF_KEY" in proc.stdout
    assert "LIVE_SECRET_GH_TOKEN" in proc.stdout
    assert "LIVE_SECRET_PRIVATE_KEY" in proc.stdout
    assert "LIVE_SECRET_SLACK_TOKEN" in proc.stdout
    assert "LIVE_SECRET_SLACK_WEBHOOK" in proc.stdout

    gh_lines = [
        int(line.split(":")[1])
        for line in proc.stdout.splitlines()
        if line.endswith(":LIVE_SECRET_GH_TOKEN")
    ]
    assert len(gh_lines) == len(gh_tokens)

    priv_lines = [
        int(line.split(":")[1])
        for line in proc.stdout.splitlines()
        if line.endswith(":LIVE_SECRET_PRIVATE_KEY")
    ]
    assert len(priv_lines) == len(priv_headers)

    # Non-echo assertions for every single canary.
    for canary in lines:
        assert canary not in combined


def test_scanner_denylist_cli_env_and_symlink_refusal(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    denylist_dir = tmp_path / "private"
    denylist_file = denylist_dir / "denylist.txt"

    literal_org = "internal-example-corp"
    literal_proj = "synth-proj-id-12345"
    regex_term = "synth-ref-9876"

    _write(
        denylist_file,
        "\n".join(
            [
                "# Private terms (comments and blanks ignored)",
                "",
                literal_org,
                literal_proj,
                r"re:\bsynth-ref-\d+\b",
            ]
        ),
    )
    _write(
        repo_dir / "docs" / "note.md",
        f"ref {literal_org.upper()} and {literal_proj}\n",
    )
    _write(
        repo_dir / "tests" / "test_sample.py",
        f"VAL = '{regex_term}'\n",
    )

    proc = subprocess.run(
        [
            sys.executable,
            str(SCANNER_PATH),
            "--root",
            str(repo_dir),
            "--denylist-file",
            str(denylist_file),
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode == 1
    combined = proc.stdout + proc.stderr
    assert "docs/note.md:1:PRIVATE_DENYLIST_MATCH" in proc.stdout
    assert "tests/test_sample.py:1:PRIVATE_DENYLIST_MATCH" in proc.stdout
    assert literal_org not in combined.lower()
    assert literal_proj not in combined.lower()
    assert regex_term not in combined.lower()

    # Env var fallback works identically.
    env = os.environ.copy()
    env["ASOF_HYGIENE_DENYLIST_FILE"] = str(denylist_file)
    env_proc = subprocess.run(
        [sys.executable, str(SCANNER_PATH), "--root", str(repo_dir)],
        capture_output=True,
        text=True,
        check=False,
        env=env,
        timeout=30,
    )
    assert env_proc.returncode == 1
    assert "PRIVATE_DENYLIST_MATCH" in env_proc.stdout
    assert literal_org not in (env_proc.stdout + env_proc.stderr).lower()

    # Symlinked denylist file must be refused.
    symlink_path = denylist_dir / "denylist_link.txt"
    symlink_path.symlink_to(denylist_file)
    sym_proc = subprocess.run(
        [
            sys.executable,
            str(SCANNER_PATH),
            "--root",
            str(repo_dir),
            "--denylist-file",
            str(symlink_path),
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert sym_proc.returncode == 2
    assert "symlink" in sym_proc.stderr.lower()

    # Invalid regex must fail without echoing the pattern.
    bad_pattern = "re:[unclosed-secret-pattern"
    bad_denylist = denylist_dir / "bad.txt"
    _write(bad_denylist, bad_pattern + "\n")
    bad_proc = subprocess.run(
        [
            sys.executable,
            str(SCANNER_PATH),
            "--root",
            str(repo_dir),
            "--denylist-file",
            str(bad_denylist),
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert bad_proc.returncode == 2
    assert "unclosed-secret-pattern" not in (bad_proc.stdout + bad_proc.stderr)


def test_scanner_blocks_pink_rose_and_inline_html(tmp_path: Path) -> None:
    scanner = _load_scanner()
    _write(
        tmp_path / "src" / "asof_monitor" / "static" / "css" / "bad.css",
        "\n".join(
            [
                ".a { color: #FB7185; }",
                ".b { color: #F43F5EFF; }",
                ".c { color: #ec489980; }",
                ".d { color: #FB7185F; }",
                ".e { background: var(--rose-500); }",
                ".f { border-color: var(--pink-400); }",
            ]
        )
        + "\n",
    )
    _write(
        tmp_path / "src" / "asof_monitor" / "templates" / "bad.html",
        '<div style="color:red" onclick="alert(1)">x</div>\n',
    )
    findings = scanner.scan_repo(tmp_path)
    hex_lines = [f.line_no for f in findings if f.rule_id == "PALETTE_PINK_ROSE_HEX"]
    assert hex_lines == [1, 2, 3]
    token_lines = [f.line_no for f in findings if f.rule_id == "PALETTE_PINK_ROSE_TOKEN"]
    assert token_lines == [5, 6]
    rule_ids = {f.rule_id for f in findings}
    assert "HTML_INLINE_STYLE" in rule_ids
    assert "HTML_INLINE_HANDLER" in rule_ids


def test_scanner_tests_dir_allows_ssrf_fixture_but_blocks_real_leaks(tmp_path: Path) -> None:
    scanner = _load_scanner()
    _write(
        tmp_path / "tests" / "test_fixture.py",
        f"SSRF_IP = '{'100.' + '64.0.1'}'\nASSERT_TZ = '{'S' + 'GT'}'\n",
    )
    assert scanner.scan_repo(tmp_path) == []

    fake_pat = "github_pat_" + ("z" * 20)
    _write(
        tmp_path / "tests" / "test_leak.py",
        f"BAD = '{'/Users/' + 'exampleuser/secret'}'\nTOK = '{fake_pat}'\n",
    )
    findings = scanner.scan_repo(tmp_path)
    rule_ids = {f.rule_id for f in findings}
    assert rule_ids == {"INTERNAL_USER_PATH", "LIVE_SECRET_GH_TOKEN"}


def test_scanner_warns_non_utf8_and_skips_binary_and_symlink(tmp_path: Path) -> None:
    target = tmp_path / "target.txt"
    _write(target, "clean line\n")
    (tmp_path / "link.txt").symlink_to(target)
    (tmp_path / "binary.dat").write_bytes(b"abc\x00100.64.1.2\x00def")
    (tmp_path / "latin.txt").write_bytes(b"caf\xe9\n")

    proc = subprocess.run(
        [sys.executable, str(SCANNER_PATH), "--root", str(tmp_path)],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode == 0
    assert "latin.txt" in proc.stderr
    assert "binary.dat" not in proc.stderr


def test_packaging_and_oss_governance_files() -> None:
    dockerfile_raw = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    dockerfile_lines = [
        line.strip()
        for line in dockerfile_raw.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert "USER 10001:10001" in dockerfile_lines
    assert any(
        line.startswith("CMD ")
        and '"--workers"' in line
        and '"1"' in line
        and '"--factory"' in line
        and "asof_monitor.main:create_app" in line
        for line in dockerfile_lines
    )
    assert not any(":latest" in line for line in dockerfile_lines)
    assert any(line.startswith("HEALTHCHECK ") for line in dockerfile_lines)
    assert any("/healthz" in line and "urllib.request" in line for line in dockerfile_lines)
    assert not any(re.search(r"\bcurl\b", line) for line in dockerfile_lines)

    compose_data = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    assert isinstance(compose_data, dict)
    service = compose_data["services"]["asof-monitor"]
    assert "ALL" in service["cap_drop"]
    assert "no-new-privileges:true" in service["security_opt"]
    assert service["read_only"] is True
    assert "127.0.0.1:8000:8000" in service["ports"]

    assert (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8").strip()
    assert "MIT License" in (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "*.db-journal" in (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
    assert (REPO_ROOT / ".github" / "workflows" / "ci.yml").is_file()


def test_admin_settings_rejects_empty_display_timezone(tmp_path: Path) -> None:
    db_path = tmp_path / "tz_check" / "asof.db"
    settings = Settings(
        db_path=db_path,
        secret_key="x" * 48,
        env="development",
        cookie_secure="false",
    )
    password = "strong-test-password-123!"
    app = main.create_app(settings)
    with TestClient(app) as client:
        _seed_admin(db_path, "tz_admin", password)
        before_tz = _read_display_timezone(db_path)

        login_page = client.get("/login")
        assert login_page.status_code == 200
        login_csrf = _extract_csrf(login_page.text)
        login_resp = client.post(
            "/login",
            data={"csrf_token": login_csrf, "username": "tz_admin", "password": password},
            follow_redirects=False,
        )
        assert login_resp.status_code == 303

        admin_page = client.get("/admin")
        assert admin_page.status_code == 200
        csrf = _extract_csrf(admin_page.text)

        resp = client.post(
            "/admin/settings",
            data={
                "csrf_token": csrf,
                "instance_name": "Ops Deck",
                "display_timezone": "",
                "default_first_run_buffer_hrs": "24",
                "default_mute_hours": "8",
            },
            follow_redirects=False,
        )
        assert resp.status_code == 422
        assert "Display timezone is required." in resp.text
        assert _read_display_timezone(db_path) == before_tz
