"""Tests for ASOF Monitor admin security, SSRF protection, host keys, and SL-2 UI hygiene."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import re
import socket
from pathlib import Path
from typing import Any

import httpx
import pytest
from jinja2 import Environment, FileSystemLoader

from asof_monitor import labels, ssrf

# --- Layer 1-2 Unit & Component Tests ---

_PACKAGE_ROOT = Path(__file__).resolve().parents[1] / "src" / "asof_monitor"
_TEMPLATES_DIR = _PACKAGE_ROOT / "templates"
_STATIC_DIR = _PACKAGE_ROOT / "static"
_TOKENS_CSS = _STATIC_DIR / "css" / "tokens.css"
_APP_CSS = _STATIC_DIR / "css" / "app.css"
_DASHBOARD_JS = _STATIC_DIR / "js" / "dashboard.js"
_ADMIN_JS = _STATIC_DIR / "js" / "admin.js"

_SL2_TEMPLATES = (
    "base.html",
    "dashboard.html",
    "admin.html",
    "wiki.html",
    "partials/recovery_codes_box.html",
)

_UNCONDITIONALLY_BLOCKED_IPS = (
    "127.0.0.1",
    "::1",
    "0.0.0.0",
    "::",
    "169.254.169.254",
    "fe80::1",
    "100.64.0.1",
    "fc00::1",
    "::ffff:169.254.169.254",
    "::ffff:127.0.0.1",
    "::127.0.0.1",
    "64:ff9b::127.0.0.1",
    "2002:7f00:0001::1",
    "224.0.0.1",
    "ff02::1",
    "fe80::1%eth0",
)

_RFC1918_IPS = (
    "10.0.0.5",
    "172.16.0.1",
    "192.168.1.1",
)

_FORBIDDEN_PINK_ROSE_PATTERNS = (
    r"#fb7185",
    r"#f43f5e",
    r"#ec4899",
    r"#fda4af",
    r"#e11d48",
    r"#db2777",
    r"#be123c",
    r"#f472b6",
    r"\brose-",
    r"\bpink-",
)

_INTERNAL_TERM_PATTERNS = (
    r"\bagentos\b",
    r"\bcontabo\b",
    r"\bmac\s+mini\b",
    r"\bmacbook\b",
    r"\bubs\b",
    r"\bvault-keyproxy\b",
    r"\bergo-proxy\b",
    r"\basof_observatory\b",
    r"\basof_spooler\b",
    r"\basof_relay\b",
    r"\basof-whois\b",
    r"\bdevttyac\b",
    r"\basof\s+v1\.1\b",
    r"\binternal\s+asof\b",
    r"\bdesign\.md\b",
    r"\bsl-1\b",
    r"\bsl-2\b",
    r"\breq-\d+\b",
    r"\bcr-\d+\b",
    r"\bg[23]-d[34]-i-\d+\b",
    r"\bdcv-[a-z0-9-]+\b",
)

_ADMIN_ONLY_SEPARATION_PATTERNS = (
    r"\bmfa\b",
    r"\btotp\b",
    r"\b2fa\b",
    r"\btwo-factor\b",
    r"\brecovery\b",
    r"host\s*api\s*key",
    r"host_api_key",
    r"asof_hk_",
    r"asof_host_key",
    r"/admin/mfa",
    r"/admin/keys",
)

_PUBLIC_IPV4 = "93.184.216.34"
_PUBLIC_IPV6 = "2001:db8::1"


def _strip_css_comments(css_text: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css_text, flags=re.DOTALL)


def _strip_js_comments(js_text: str) -> str:
    """Strip true JS // and /* */ comments while preserving string/template literals."""
    out: list[str] = []
    i = 0
    n = len(js_text)
    quote: str | None = None
    in_line_comment = False
    in_block_comment = False

    while i < n:
        ch = js_text[i]
        nxt = js_text[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append(ch)
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                out.append(" ")
                i += 2
            else:
                if ch == "\n":
                    out.append(ch)
                i += 1
            continue

        if quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue

        if ch in ("'", '"', "`"):
            quote = ch
            out.append(ch)
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue

        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _extract_css_block(css_text: str, selector_substring: str) -> str:
    idx = css_text.find(selector_substring)
    assert idx != -1, f"CSS selector {selector_substring!r} not found"
    open_brace = css_text.index("{", idx)
    close_brace = css_text.index("}", open_brace)
    return css_text[open_brace + 1 : close_brace]


def _extract_css_vars(block: str) -> dict[str, str]:
    return {
        name: value.strip()
        for name, value in re.findall(r"(--[a-z0-9-]+)\s*:\s*([^;]+);", block)
    }


def _make_addrinfo(ip: str, port: int = 443) -> tuple[Any, ...]:
    if ":" in ip:
        return (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip, port, 0, 0))
    return (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))


def _format_literal_host(ip: str) -> str:
    return f"[{ip}]" if ":" in ip else ip


# ---------------------------------------------------------------------------
# 1. ssrf.py Unit & Component Tests (TC-8, G2-D4-I-01)
# ---------------------------------------------------------------------------


class TestSsrfIpPolicy:
    @pytest.mark.parametrize("ip", _UNCONDITIONALLY_BLOCKED_IPS)
    async def test_unconditionally_blocked_literal_ips_even_when_private_allowed(
        self, ip: str
    ) -> None:
        url = f"https://{_format_literal_host(ip)}/hook"
        with pytest.raises(ssrf.WebhookBlockedError):
            await ssrf.validate_and_pin_url(url, allow_private_webhooks=True)
        assert ssrf._is_ip_allowed(ip, allow_private_webhooks=True) is False

    @pytest.mark.parametrize("ip", _UNCONDITIONALLY_BLOCKED_IPS)
    async def test_unconditionally_blocked_dns_records_even_when_private_allowed(
        self, monkeypatch: pytest.MonkeyPatch, ip: str
    ) -> None:
        loop = asyncio.get_running_loop()
        calls: list[tuple[str, int]] = []

        async def fake_getaddrinfo(
            host: str, port: int, *args: Any, **kwargs: Any
        ) -> list[tuple[Any, ...]]:
            calls.append((host, port))
            return [_make_addrinfo(ip, port)]

        monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
        with pytest.raises(ssrf.WebhookBlockedError):
            await ssrf.validate_and_pin_url(
                "https://hooks.example.com/hook", allow_private_webhooks=True
            )
        assert calls == [("hooks.example.com", 443)]

    async def test_percent_encoded_ipv6_zone_id_literal_blocked(self) -> None:
        with pytest.raises(ssrf.WebhookBlockedError):
            await ssrf.validate_and_pin_url(
                "https://[fe80::1%25eth0]/hook", allow_private_webhooks=True
            )

    @pytest.mark.parametrize("ip", _RFC1918_IPS)
    async def test_rfc1918_literal_toggled_by_allow_private_webhooks(
        self, ip: str
    ) -> None:
        url = f"https://{ip}/hook"
        with pytest.raises(ssrf.WebhookBlockedError):
            await ssrf.validate_and_pin_url(url, allow_private_webhooks=False)

        target = await ssrf.validate_and_pin_url(url, allow_private_webhooks=True)
        assert target.pinned_ip == ip
        assert target.pinned_url == f"https://{ip}:443/hook"
        assert target.host_header == ip
        assert target.original_host == ip
        assert target.port == 443
        assert target.scheme == "https"

    @pytest.mark.parametrize(
        ("mapped_ip", "expected_ipv4"),
        [
            ("::ffff:10.0.0.5", "10.0.0.5"),
            ("::ffff:172.16.0.1", "172.16.0.1"),
            ("::ffff:192.168.1.1", "192.168.1.1"),
        ],
    )
    async def test_ipv4_mapped_rfc1918_unwraps_and_respects_policy(
        self, mapped_ip: str, expected_ipv4: str
    ) -> None:
        url = f"https://[{mapped_ip}]/hook"
        with pytest.raises(ssrf.WebhookBlockedError):
            await ssrf.validate_and_pin_url(url, allow_private_webhooks=False)

        target = await ssrf.validate_and_pin_url(url, allow_private_webhooks=True)
        assert target.pinned_ip == expected_ipv4
        assert target.pinned_url == f"https://{expected_ipv4}:443/hook"

    @pytest.mark.parametrize("ip", _RFC1918_IPS)
    async def test_rfc1918_dns_record_toggled_by_allow_private_webhooks(
        self, monkeypatch: pytest.MonkeyPatch, ip: str
    ) -> None:
        loop = asyncio.get_running_loop()

        async def fake_getaddrinfo(
            host: str, port: int, *args: Any, **kwargs: Any
        ) -> list[tuple[Any, ...]]:
            return [_make_addrinfo(ip, port)]

        monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
        with pytest.raises(ssrf.WebhookBlockedError):
            await ssrf.validate_and_pin_url(
                "https://internal.example.local/hook", allow_private_webhooks=False
            )

        target = await ssrf.validate_and_pin_url(
            "https://internal.example.local/hook", allow_private_webhooks=True
        )
        assert target.pinned_ip == ip
        assert target.pinned_url == f"https://{ip}:443/hook"
        assert target.host_header == "internal.example.local"

    async def test_valid_ipv6_literal_pins_bracketed_url_host_and_sni(self) -> None:
        url = f"https://[{_PUBLIC_IPV6}]:8443/hook"
        target = await ssrf.validate_and_pin_url(url)
        assert target.pinned_url == f"https://[{_PUBLIC_IPV6}]:8443/hook"
        assert target.host_header == f"[{_PUBLIC_IPV6}]:8443"
        assert target.pinned_ip == _PUBLIC_IPV6
        assert target.original_host == _PUBLIC_IPV6
        assert target.port == 8443

        captured: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            captured.append(request)
            return httpx.Response(204)

        result = await ssrf.deliver_webhook(
            url,
            {"event": "job.failed"},
            transport=httpx.MockTransport(handler),
        )
        assert result.ok is True
        assert result.status_code == 204
        assert result.pinned_ip == _PUBLIC_IPV6
        assert len(captured) == 1
        req = captured[0]
        assert str(req.url) == f"https://[{_PUBLIC_IPV6}]:8443/hook"
        assert req.headers["Host"] == f"[{_PUBLIC_IPV6}]:8443"
        assert req.extensions["sni_hostname"] == _PUBLIC_IPV6


class TestSsrfDnsPinningAndDelivery:
    async def test_dns_resolved_once_and_pins_ip_host_and_sni(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        loop = asyncio.get_running_loop()
        resolve_calls = 0

        async def fake_getaddrinfo(
            host: str, port: int, *args: Any, **kwargs: Any
        ) -> list[tuple[Any, ...]]:
            nonlocal resolve_calls
            resolve_calls += 1
            assert host == "hooks.example.com"
            assert port == 8443
            return [_make_addrinfo(_PUBLIC_IPV4, port)]

        monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
        captured: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            captured.append(request)
            return httpx.Response(200, json={"received": True})

        result = await ssrf.deliver_webhook(
            "https://hooks.example.com:8443/events?source=asof",
            {"job": "nightly", "status": "failed"},
            transport=httpx.MockTransport(handler),
        )
        assert resolve_calls == 1
        assert result == ssrf.WebhookDeliveryResult(
            status_code=200, ok=True, pinned_ip=_PUBLIC_IPV4
        )
        assert len(captured) == 1
        req = captured[0]
        assert str(req.url) == f"https://{_PUBLIC_IPV4}:8443/events?source=asof"
        assert req.headers["Host"] == "hooks.example.com:8443"
        assert req.extensions["sni_hostname"] == "hooks.example.com"
        assert "X-ASOF-Signature-256" not in req.headers

    async def test_dns_ipv6_answer_formats_bracketed_pinned_url(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        loop = asyncio.get_running_loop()

        async def fake_getaddrinfo(
            host: str, port: int, *args: Any, **kwargs: Any
        ) -> list[tuple[Any, ...]]:
            return [_make_addrinfo(_PUBLIC_IPV6, port)]

        monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
        target = await ssrf.validate_and_pin_url("https://v6.example.com/hook")
        assert target.pinned_url == f"https://[{_PUBLIC_IPV6}]:443/hook"
        assert target.host_header == "v6.example.com"
        assert target.original_host == "v6.example.com"
        assert target.pinned_ip == _PUBLIC_IPV6

    @pytest.mark.parametrize(
        "blocked_second_ip",
        [
            "169.254.169.254",
            "127.0.0.1",
            "::ffff:169.254.169.254",
            "fe80::1%eth0",
        ],
    )
    async def test_mixed_dns_records_fail_closed(
        self, monkeypatch: pytest.MonkeyPatch, blocked_second_ip: str
    ) -> None:
        loop = asyncio.get_running_loop()

        async def fake_getaddrinfo(
            host: str, port: int, *args: Any, **kwargs: Any
        ) -> list[tuple[Any, ...]]:
            return [
                _make_addrinfo(_PUBLIC_IPV4, port),
                _make_addrinfo(blocked_second_ip, port),
            ]

        monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
        with pytest.raises(ssrf.WebhookBlockedError):
            await ssrf.validate_and_pin_url(
                "https://mixed.example.com/hook", allow_private_webhooks=True
            )

    async def test_dns_empty_and_oserror_raise_blocked(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        loop = asyncio.get_running_loop()

        async def fake_empty(
            host: str, port: int, *args: Any, **kwargs: Any
        ) -> list[tuple[Any, ...]]:
            return []

        monkeypatch.setattr(loop, "getaddrinfo", fake_empty)
        with pytest.raises(ssrf.WebhookBlockedError):
            await ssrf.validate_and_pin_url("https://empty.example.com/hook")

        async def fake_error(
            host: str, port: int, *args: Any, **kwargs: Any
        ) -> list[tuple[Any, ...]]:
            raise socket.gaierror("resolution failed")

        monkeypatch.setattr(loop, "getaddrinfo", fake_error)
        with pytest.raises(ssrf.WebhookBlockedError):
            await ssrf.validate_and_pin_url("https://missing.example.com/hook")

    @pytest.mark.parametrize("status_code", [301, 302, 307])
    async def test_redirects_raise_webhook_blocked_without_following(
        self, monkeypatch: pytest.MonkeyPatch, status_code: int
    ) -> None:
        loop = asyncio.get_running_loop()

        async def fake_getaddrinfo(
            host: str, port: int, *args: Any, **kwargs: Any
        ) -> list[tuple[Any, ...]]:
            return [_make_addrinfo(_PUBLIC_IPV4, port)]

        monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
        request_count = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal request_count
            request_count += 1
            return httpx.Response(
                status_code,
                headers={"Location": "https://127.0.0.1/internal"},
            )

        with pytest.raises(ssrf.WebhookBlockedError, match="redirect"):
            await ssrf.deliver_webhook(
                "https://hooks.example.com/hook",
                {"event": "test"},
                transport=httpx.MockTransport(handler),
            )
        assert request_count == 1

    @pytest.mark.parametrize(
        "bad_url",
        [
            "http://hooks.example.com/hook",
            "ftp://hooks.example.com/hook",
            "file:///etc/passwd",
            "https://user:pass@hooks.example.com/hook",
            "https://token@hooks.example.com/hook",
            "https://@hooks.example.com/hook",
            "",
            "   ",
            "https://hooks.example.com/hook\r\nX-Injected: 1",
            "https://hooks.example.com\\@evil.example/hook",
            "https://hooks.example.com:99999/hook",
            "https:///no-host",
        ],
    )
    async def test_disallowed_schemes_credentials_and_malformed_urls_blocked(
        self, bad_url: str
    ) -> None:
        with pytest.raises(ssrf.WebhookBlockedError):
            await ssrf.validate_and_pin_url(bad_url, allow_private_webhooks=True)

    async def test_hmac_sha256_signature_header_matches_payload_bytes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        loop = asyncio.get_running_loop()

        async def fake_getaddrinfo(
            host: str, port: int, *args: Any, **kwargs: Any
        ) -> list[tuple[Any, ...]]:
            return [_make_addrinfo(_PUBLIC_IPV4, port)]

        monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
        secret = "whsec_unit_test_signing_key"
        captured: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            captured.append(request)
            return httpx.Response(202)

        result = await ssrf.deliver_webhook(
            "https://hooks.example.com/secret/path?token=xyz",
            {"b": 2, "a": 1},
            signing_secret=secret,
            transport=httpx.MockTransport(handler),
        )
        assert result.ok is True
        assert len(captured) == 1
        req = captured[0]
        assert req.content == b'{"a":1,"b":2}'
        expected_hex = hmac.new(
            secret.encode("utf-8"), req.content, hashlib.sha256
        ).hexdigest()
        assert req.headers["X-ASOF-Signature-256"] == f"sha256={expected_hex}"
        assert ssrf.sign_webhook_payload(req.content, secret) == f"sha256={expected_hex}"

    def test_sign_webhook_payload_rejects_invalid_inputs(self) -> None:
        with pytest.raises(TypeError):
            ssrf.sign_webhook_payload("not-bytes", "secret")  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            ssrf.sign_webhook_payload(b"{}", "")

    @pytest.mark.parametrize("bad_timeout", [0, -1, True, float("nan"), float("inf")])
    async def test_deliver_webhook_rejects_invalid_timeout(
        self, bad_timeout: float
    ) -> None:
        with pytest.raises(ValueError, match="timeout_sec"):
            await ssrf.deliver_webhook(
                f"https://{_PUBLIC_IPV4}/hook",
                {"a": 1},
                timeout_sec=bad_timeout,
            )

    async def test_deliver_webhook_timeout_and_non_2xx_mask_secret_url(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        loop = asyncio.get_running_loop()

        async def fake_getaddrinfo(
            host: str, port: int, *args: Any, **kwargs: Any
        ) -> list[tuple[Any, ...]]:
            return [_make_addrinfo(_PUBLIC_IPV4, port)]

        monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
        secret_url = "https://hooks.example.com/services/T123/SECRET_TOKEN?api=supersecret"

        def timeout_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timed out", request=request)

        with pytest.raises(ssrf.WebhookDeliveryError) as exc_info:
            await ssrf.deliver_webhook(
                secret_url,
                {"event": "test"},
                transport=httpx.MockTransport(timeout_handler),
            )
        msg = str(exc_info.value)
        assert "https://hooks.example.com/***" in msg
        assert "SECRET_TOKEN" not in msg
        assert "supersecret" not in msg

        def server_err_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(503)

        result = await ssrf.deliver_webhook(
            secret_url,
            {"event": "test"},
            transport=httpx.MockTransport(server_err_handler),
        )
        assert result == ssrf.WebhookDeliveryResult(
            status_code=503, ok=False, pinned_ip=_PUBLIC_IPV4
        )

    @pytest.mark.parametrize(
        ("raw_url", "expected"),
        [
            (
                "https://hooks.example.com/services/T01/B02/secret_token?key=val#frag",
                "https://hooks.example.com/***",
            ),
            (
                "https://hooks.example.com:8443/private/hook?token=abc",
                "https://hooks.example.com:8443/***",
            ),
            (
                "https://[2001:db8::1]:8443/token-path?a=b",
                "https://[2001:db8::1]:8443/***",
            ),
            (
                "https://[2001:db8::1]:443/token-path",
                "https://[2001:db8::1]/***",
            ),
            ("http://internal.local:8080/hook/secret", "http://internal.local:8080/***"),
            ("", "https://***/***"),
            ("not-a-url", "https://***/***"),
            ("https://[fe80::1%eth0]/hook", "https://***/***"),
            ("https://hooks.example.com/bad\npath", "https://***/***"),
        ],
    )
    def test_mask_webhook_url_hides_token_path_and_query(
        self, raw_url: str, expected: str
    ) -> None:
        assert ssrf.mask_webhook_url(raw_url) == expected


# ---------------------------------------------------------------------------
# 2. Static SL-2 UI / JS / CSS Hygiene & Separation (G2-D4-I-01, REQ-7, REQ-11, DCV-P2B1-01)
# ---------------------------------------------------------------------------


class TestStaticSl2HygieneAndSeparation:
    def test_strip_js_comments_preserves_string_literals_and_strips_comments(self) -> None:
        sample = (
            'const a = "https://cdn.example/x // keep"; // drop line\n'
            "const b = 'https://cdn.example/y /* keep */'; /* drop block */\n"
            'const c = `https://cdn.example/z // keep ${a}`;\n'
            'const d = "escaped \\" // still string";\n'
            "const e = 1 /* mid */ + 2;\n"
        )
        stripped = _strip_js_comments(sample)
        assert '"https://cdn.example/x // keep"' in stripped
        assert "'https://cdn.example/y /* keep */'" in stripped
        assert "`https://cdn.example/z // keep ${a}`" in stripped
        assert '"escaped \\" // still string"' in stripped
        assert "drop line" not in stripped
        assert "drop block" not in stripped
        assert "mid" not in stripped

    def test_all_sl2_templates_css_js_hygiene_invariants(self) -> None:
        assets: dict[str, tuple[str, str]] = {}
        for rel_name in _SL2_TEMPLATES:
            raw = (_TEMPLATES_DIR / rel_name).read_text(encoding="utf-8")
            assets[rel_name] = (raw, raw)

        app_css_raw = _APP_CSS.read_text(encoding="utf-8")
        assets["app.css"] = (app_css_raw, _strip_css_comments(app_css_raw))

        for js_name, js_path in (
            ("dashboard.js", _DASHBOARD_JS),
            ("admin.js", _ADMIN_JS),
        ):
            raw_js = js_path.read_text(encoding="utf-8")
            assets[js_name] = (raw_js, _strip_js_comments(raw_js))

        for asset_name, (raw_content, code_content) in assets.items():
            assert re.search(r"\bstyle\s*=", code_content, re.IGNORECASE) is None, (
                f"Inline style= found in {asset_name}"
            )
            assert re.search(r"\bon[a-z]+\s*=", code_content, re.IGNORECASE) is None, (
                f"Inline on*= handler found in {asset_name}"
            )
            assert re.search(r"\bxmlns\s*=", code_content, re.IGNORECASE) is None, (
                f"xmlns= attribute found in {asset_name}"
            )
            url_scan_content = (
                code_content.replace('placeholder="https://hooks.example.com/alerts"', "", 1)
                if asset_name == "admin.html"
                else code_content
            )
            assert re.search(r"https?://", url_scan_content, re.IGNORECASE) is None, (
                f"External http(s):// URL found in {asset_name}"
            )
            assert re.search(r"\bSGT\b", code_content) is None, (
                f"Hardcoded SGT timezone found in {asset_name}"
            )

            lowered_code = code_content.lower()
            for cdn_marker in ("fonts.googleapis", "unpkg", "jsdelivr", "@import"):
                assert cdn_marker not in lowered_code, (
                    f"External CDN/import marker {cdn_marker!r} found in {asset_name}"
                )

            for pattern in _FORBIDDEN_PINK_ROSE_PATTERNS:
                assert re.search(pattern, lowered_code) is None, (
                    f"Forbidden pink/rose token {pattern!r} found in {asset_name}"
                )

            for pattern in _INTERNAL_TERM_PATTERNS:
                assert re.search(pattern, lowered_code) is None, (
                    f"Internal term {pattern!r} found in {asset_name}"
                )

            if asset_name.endswith(".js"):
                for unsafe in ("eval(", "innerHTML", "outerHTML", "document.write"):
                    assert unsafe not in code_content, (
                        f"Unsafe JS sink {unsafe!r} found in {asset_name}"
                    )

    def test_dashboard_has_zero_mfa_totp_recovery_or_host_key_controls(self) -> None:
        dashboard_html = (_TEMPLATES_DIR / "dashboard.html").read_text(encoding="utf-8")
        dashboard_js = _strip_js_comments(_DASHBOARD_JS.read_text(encoding="utf-8"))

        for asset_name, content in (
            ("dashboard.html", dashboard_html),
            ("dashboard.js", dashboard_js),
        ):
            for pattern in _ADMIN_ONLY_SEPARATION_PATTERNS:
                assert re.search(pattern, content, re.IGNORECASE) is None, (
                    f"Admin-only auth/key control {pattern!r} leaked into {asset_name}"
                )

    def test_wiki_uses_asof_api_key_only_and_renders_all_11_canonical_labels(self) -> None:
        wiki_raw = (_TEMPLATES_DIR / "wiki.html").read_text(encoding="utf-8")
        assert "ASOF_API_KEY" in wiki_raw
        assert "ASOF_HOST_KEY" not in wiki_raw

        assert len(labels.LABELS) == 11
        for key in labels.LABELS:
            assert f"labels.{key}" in wiki_raw, f"wiki.html missing labels.{key}"

        env = Environment(loader=FileSystemLoader(_TEMPLATES_DIR), autoescape=True)
        rendered = env.get_template("wiki.html").render(
            app_name="ASOF Monitor",
            instance_settings={"instance_name": "Test Deck"},
            prepaint_theme_script="",
            labels=labels.LABELS,
            key_rotation_warn_days=90,
            csrf_token="csrf-test-token",
            user={"username": "admin", "role_id": "admin"},
        )
        assert "ASOF_API_KEY" in rendered
        assert "ASOF_HOST_KEY" not in rendered
        for key, canonical_label in labels.LABELS.items():
            assert canonical_label in rendered, (
                f"Rendered wiki.html missing canonical label {key!r}: {canonical_label!r}"
            )

    def test_app_css_scrim_mobile_buffer_zero_blur_leds_and_dark_controls(self) -> None:
        tokens_css = _strip_css_comments(_TOKENS_CSS.read_text(encoding="utf-8"))
        app_css = _strip_css_comments(_APP_CSS.read_text(encoding="utf-8"))

        # Zero hardcoded hex colors and zero undefined --asof-* references in app.css
        assert re.findall(r"#[0-9a-fA-F]{3,8}", app_css) == []
        defined_vars = set(re.findall(r"(--asof-[a-z0-9-]+)\s*:", tokens_css))
        used_vars = set(re.findall(r"--asof-[a-z0-9-]+", app_css))
        assert sorted(used_vars - defined_vars) == []

        # 32px light fade scrim on .timeline-fade
        fade_block = _extract_css_block(app_css, ".timeline-fade {")
        assert re.search(r"height\s*:\s*32px\s*;", fade_block) is not None
        assert (
            "linear-gradient(to bottom, transparent, var(--asof-bg-surface))"
            in fade_block
        )

        # 76px centered .buffer-input (desktop and mobile media query)
        desktop_buffer = _extract_css_block(app_css, ".buffer-input {")
        assert re.search(r"width\s*:\s*76px\s*;", desktop_buffer) is not None
        assert re.search(r"text-align\s*:\s*center\s*;", desktop_buffer) is not None

        mobile_idx = app_css.find("@media (max-width: 767px)")
        assert mobile_idx != -1
        mobile_section = app_css[mobile_idx:]
        mobile_buffer_match = re.search(
            r"\.buffer-input\s*\{[^}]*width\s*:\s*76px\s*;[^}]*text-align\s*:\s*center\s*;[^}]*\}",
            mobile_section,
            re.DOTALL,
        )
        assert mobile_buffer_match is not None

        # Zero blur/glow LEDs: no blur() anywhere and ringed 0 0 0 3px halos only
        assert re.search(r"\bblur\s*\(", app_css, re.IGNORECASE) is None
        box_shadows = re.findall(r"box-shadow\s*:\s*([^;]+);", app_css)
        assert len(box_shadows) >= 8
        for shadow in box_shadows:
            if "led-ring-" in shadow:
                assert re.fullmatch(
                    r"0 0 0 3px var\(--asof-led-ring-(?:healthy|alert|accent|paused)\)",
                    shadow.strip(),
                ), f"Unexpected LED box-shadow halo: {shadow!r}"

        # Dark controls bound to #141312 strictly through tokens.css variables
        dark_vars = _extract_css_vars(_extract_css_block(tokens_css, '[data-theme="dark"]'))
        assert dark_vars["--asof-bg-canvas"].upper() == "#141312"
        assert dark_vars["--asof-bg-input"].upper() == "#141312"

        controls_block = _extract_css_block(app_css, ".field-input,\n.buffer-input,")
        assert "background-color: var(--asof-bg-canvas);" in controls_block
        assert "color: var(--asof-text-primary);" in controls_block

        autofill_block = _extract_css_block(app_css, ".app-body input:-webkit-autofill,")
        assert "0 0 0 1000px var(--asof-bg-canvas) inset" in autofill_block

        light_controls_block = _extract_css_block(
            app_css, '[data-theme="light"] .field-input,'
        )
        assert "background-color: var(--asof-bg-surface);" in light_controls_block


# ---------------------------------------------------------------------------
# Layer 3 Integration Tests (SQLite WAL + FastAPI TestClient/ASGI)
# ---------------------------------------------------------------------------

import sqlite3
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

import pyotp
from fastapi.testclient import TestClient

from asof_monitor import config, main, security
from asof_monitor.routers import admin as admin_router
from asof_monitor.routers import auth as auth_router
from asof_monitor.routers import dashboard as dashboard_router

_L3_SECRET = "l3-test-secret-key-at-least-32-bytes-long!"
_L3_FIXED_TIME = 1_765_000_000
_L3_STEP_SECONDS = 30
_L3_HOST_KEY_RE = re.compile(r"asof_hk_[0-9a-f]{12}_[A-Za-z0-9_-]{43}")
_L3_RECOVERY_CODE_RE = re.compile(r"[0-9A-HJ-KM-NP-TV-Z]{4}(?:-[0-9A-HJ-KM-NP-TV-Z]{4}){3}")


def _l3_settings(
    db_path: Path,
    *,
    allow_private_webhooks: bool = False,
    key_rotation_warn_days: int = 90,
) -> config.Settings:
    return config.Settings(
        db_path=db_path,
        secret_key=_L3_SECRET,
        env="production",
        cookie_secure="false",
        trusted_proxy_ips=(),
        allow_private_webhooks=allow_private_webhooks,
        key_rotation_warn_days=key_rotation_warn_days,
        run_retention_days=30,
        audit_retention_days=90,
    )


def _l3_csrf(html_text: str) -> str:
    match = re.search(
        r'name="csrf_token"\s+value="([0-9a-f]{64})"',
        html_text,
    )
    assert match is not None, "CSRF hidden input not found in rendered HTML"
    return match.group(1)


def _l3_totp_at(secret: str, timestamp: int) -> str:
    return pyotp.TOTP(secret).at(timestamp)


def _l3_extract_manual_totp_secret(html_text: str) -> str:
    match = re.search(
        r'id="totp-manual-secret"[^>]*>([^<]+)</code>',
        html_text,
    )
    assert match is not None, "Manual TOTP secret not found in rendered HTML"
    return match.group(1).replace(" ", "").strip()


def _l3_extract_recovery_codes(html_text: str) -> list[str]:
    matches = re.findall(
        r'data-recovery-code[^>]*>([^<]+)</code>',
        html_text,
    )
    return [m.strip() for m in matches]


def _l3_extract_new_api_key(html_text: str) -> str:
    match = re.search(
        r'id="new-host-api-key"[^>]*>([^<]+)</code>',
        html_text,
    )
    assert match is not None, "New Host API Key not found in rendered HTML"
    return match.group(1).strip()


def _l3_query_one(
    db_path: Path, sql: str, params: tuple[Any, ...] = ()
) -> sqlite3.Row | None:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(sql, params).fetchone()
    finally:
        conn.close()


def _l3_query_all(
    db_path: Path, sql: str, params: tuple[Any, ...] = ()
) -> list[sqlite3.Row]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def _l3_execute(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> int:
    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.execute(sql, params)
        conn.commit()
        return int(cur.lastrowid or 0)
    finally:
        conn.close()


def _l3_raw_db_bytes(db_path: Path) -> bytes:
    """Return raw bytes across SQLite DB + WAL/SHM sidecars for at-rest plaintext checks."""
    chunks: list[bytes] = []
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        if p.is_file():
            chunks.append(p.read_bytes())
    return b"".join(chunks)


def _l3_cookie_headers(resp: httpx.Response, name: str) -> list[str]:
    return [v for v in resp.headers.get_list("set-cookie") if v.startswith(f"{name}=")]


def _l3_seed_user(
    db_path: Path,
    *,
    username: str,
    password: str,
    role_id: str = "admin",
    mfa_enabled: int = 0,
    totp_secret: str | None = None,
    is_active: int = 1,
) -> int:
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    pw_hash = security.hash_password(password)
    totp_enc = (
        security.encrypt_secret(totp_secret, _L3_SECRET, purpose="totp")
        if totp_secret
        else None
    )
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            INSERT OR IGNORE INTO instance_settings (
                id, instance_name, display_timezone,
                default_first_run_buffer_hrs, default_mute_hours, updated_at
            )
            VALUES (1, 'ASOF Monitor', 'UTC', 24, 8, ?)
            """,
            (now_iso,),
        )
        cur = conn.execute(
            """
            INSERT INTO users (
                username, password_hash, role_id, mfa_enabled, totp_secret_enc,
                is_active, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (username, pw_hash, role_id, mfa_enabled, totp_enc, is_active, now_iso, now_iso),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def _l3_login(client: TestClient, username: str, password: str) -> httpx.Response:
    login_page = client.get("/login")
    csrf = _l3_csrf(login_page.text)
    return client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": csrf},
        follow_redirects=False,
    )


def _l3_patch_dns(
    monkeypatch: pytest.MonkeyPatch,
    resolver: Any,
) -> None:
    """Patch event-loop getaddrinfo so TestClient worker loop uses mocked DNS only."""
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", resolver)


# ---------------------------------------------------------------------------
# TC-5: MFA & Recovery Codes Lifecycle (SQLite WAL + ASGI)
# ---------------------------------------------------------------------------


class TestTC5MfaAndRecoveryLifecycle:
    def test_mfa_init_confirm_checkbox_gate_and_cr01_guard(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(security.time, "time", lambda: float(_L3_FIXED_TIME))
        db_path = tmp_path / "tc5_lifecycle" / "asof.db"
        pw = "tc5-admin-strong-password!"
        app = main.create_app(_l3_settings(db_path))

        with TestClient(app) as client:
            user_id = _l3_seed_user(db_path, username="tc5_admin", password=pw)
            r_login = _l3_login(client, "tc5_admin", pw)
            assert r_login.status_code == 303
            assert r_login.headers["location"] == "/"

            admin_page = client.get("/admin")
            assert admin_page.status_code == 200
            assert admin_page.headers["cache-control"] == "no-store"
            assert admin_page.headers["pragma"] == "no-cache"
            csrf = _l3_csrf(admin_page.text)

            # Start MFA setup -> renders 10 recovery codes once with required UI controls
            r_init = client.post(
                "/admin/mfa/init",
                data={"csrf_token": csrf, "current_password": pw},
                follow_redirects=False,
            )
            assert r_init.status_code == 200
            assert r_init.headers["cache-control"] == "no-store"
            assert r_init.headers["pragma"] == "no-cache"
            assert "Copy All" in r_init.text
            assert "Download .txt" in r_init.text
            assert "data-saved-confirmation" in r_init.text
            assert "data-mfa-confirm-btn" in r_init.text

            from html.parser import HTMLParser

            class _ConfirmBtnParser(HTMLParser):
                def __init__(self) -> None:
                    super().__init__()
                    self.matches: list[dict[str, str | None]] = []

                def handle_starttag(
                    self, tag: str, attrs: list[tuple[str, str | None]]
                ) -> None:
                    if tag.lower() == "button":
                        attr_map = {k.lower(): v for k, v in attrs}
                        if "data-mfa-confirm-btn" in attr_map:
                            self.matches.append(attr_map)

            btn_parser = _ConfirmBtnParser()
            btn_parser.feed(r_init.text)
            assert len(btn_parser.matches) == 1
            assert "disabled" in btn_parser.matches[0]

            totp_secret = _l3_extract_manual_totp_secret(r_init.text)
            codes = _l3_extract_recovery_codes(r_init.text)
            assert len(codes) == 10
            assert len(set(codes)) == 10
            for code in codes:
                assert _L3_RECOVERY_CODE_RE.fullmatch(code), f"Unexpected code format: {code}"

            # Recovery codes and TOTP secret must not be stored in plaintext in SQLite
            raw_db = _l3_raw_db_bytes(db_path)
            assert totp_secret.encode("utf-8") not in raw_db
            for code in codes:
                assert code.encode("utf-8") not in raw_db
                assert security.normalize_recovery_code(code).encode("utf-8") not in raw_db

            valid_code = _l3_totp_at(totp_secret, _L3_FIXED_TIME)

            # saved_confirmation=false -> 400 and MFA remains disabled
            r_confirm_false = client.post(
                "/admin/mfa/confirm",
                data={
                    "csrf_token": csrf,
                    "current_password": pw,
                    "totp_code": valid_code,
                    "saved_confirmation": "false",
                },
                follow_redirects=False,
            )
            assert r_confirm_false.status_code == 400
            assert r_confirm_false.headers["cache-control"] == "no-store"
            user_row = _l3_query_one(db_path, "SELECT mfa_enabled FROM users WHERE id = ?", (user_id,))
            assert user_row is not None and int(user_row["mfa_enabled"]) == 0

            # saved_confirmation=true + valid TOTP -> enables MFA (303)
            r_confirm_ok = client.post(
                "/admin/mfa/confirm",
                data={
                    "csrf_token": csrf,
                    "current_password": pw,
                    "totp_code": valid_code,
                    "saved_confirmation": "true",
                },
                follow_redirects=False,
            )
            assert r_confirm_ok.status_code == 303
            assert r_confirm_ok.headers["location"] == "/admin?notice=mfa_enabled"
            user_row = _l3_query_one(db_path, "SELECT mfa_enabled, totp_secret_enc FROM users WHERE id = ?", (user_id,))
            assert user_row is not None and int(user_row["mfa_enabled"]) == 1
            orig_totp_enc = str(user_row["totp_secret_enc"])

            # Subsequent GET /admin does NOT re-display plaintext recovery codes
            r_after = client.get("/admin")
            assert r_after.status_code == 200
            assert r_after.headers["cache-control"] == "no-store"
            assert _l3_extract_recovery_codes(r_after.text) == []
            for code in codes:
                assert code not in r_after.text
                assert security.normalize_recovery_code(code) not in r_after.text
            assert (
                re.search(
                    r"Enabled\s*(?:&middot;|·)\s*10\s+codes\s+left",
                    r_after.text,
                )
                is not None
            )
            assert (
                re.search(
                    r"Unused recovery codes remaining:\s*<strong>10</strong>",
                    r_after.text,
                )
                is not None
            )

            # CR-01: POST /admin/mfa/init when mfa_enabled == 1 returns 400 and preserves state
            r_reinit = client.post(
                "/admin/mfa/init",
                data={"csrf_token": csrf, "current_password": pw},
                follow_redirects=False,
            )
            assert r_reinit.status_code == 400
            assert "already enabled" in r_reinit.text.lower()
            user_row = _l3_query_one(db_path, "SELECT mfa_enabled, totp_secret_enc FROM users WHERE id = ?", (user_id,))
            assert user_row is not None
            assert int(user_row["mfa_enabled"]) == 1
            assert str(user_row["totp_secret_enc"]) == orig_totp_enc
            assert len(_l3_query_all(db_path, "SELECT id FROM recovery_codes WHERE user_id = ? AND used_at IS NULL", (user_id,))) == 10

    def test_recovery_login_single_use_regenerate_and_disable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(security.time, "time", lambda: float(_L3_FIXED_TIME))
        db_path = tmp_path / "tc5_recovery" / "asof.db"
        pw = "tc5-recovery-strong-password!"
        app = main.create_app(_l3_settings(db_path))

        with TestClient(app) as client:
            user_id = _l3_seed_user(db_path, username="tc5_rec", password=pw)
            assert _l3_login(client, "tc5_rec", pw).status_code == 303
            csrf = _l3_csrf(client.get("/admin").text)

            r_init = client.post(
                "/admin/mfa/init",
                data={"csrf_token": csrf, "current_password": pw},
                follow_redirects=False,
            )
            totp_secret = _l3_extract_manual_totp_secret(r_init.text)
            old_codes = _l3_extract_recovery_codes(r_init.text)
            assert len(old_codes) == 10

            r_confirm = client.post(
                "/admin/mfa/confirm",
                data={
                    "csrf_token": csrf,
                    "current_password": pw,
                    "totp_code": _l3_totp_at(totp_secret, _L3_FIXED_TIME),
                    "saved_confirmation": "true",
                },
                follow_redirects=False,
            )
            assert r_confirm.status_code == 303

            # Single-use recovery login consumes old_codes[0] atomically
            client.cookies.clear()
            r_s1 = _l3_login(client, "tc5_rec", pw)
            assert r_s1.status_code == 303
            assert r_s1.headers["location"] == "/login/mfa"
            rec_csrf = _l3_csrf(client.get("/login/recovery").text)
            r_rec_ok = client.post(
                "/login/recovery",
                data={"recovery_code": old_codes[0], "csrf_token": rec_csrf},
                follow_redirects=False,
            )
            assert r_rec_ok.status_code == 303
            assert r_rec_ok.headers["location"] == "/"
            assert len(_l3_query_all(db_path, "SELECT id FROM recovery_codes WHERE user_id = ? AND used_at IS NOT NULL", (user_id,))) == 1
            assert len(_l3_query_all(db_path, "SELECT id FROM recovery_codes WHERE user_id = ? AND used_at IS NULL", (user_id,))) == 9

            # Reusing old_codes[0] fails with 401
            client.cookies.clear()
            assert _l3_login(client, "tc5_rec", pw).status_code == 303
            rec_csrf2 = _l3_csrf(client.get("/login/recovery").text)
            r_rec_reuse = client.post(
                "/login/recovery",
                data={"recovery_code": old_codes[0], "csrf_token": rec_csrf2},
                follow_redirects=False,
            )
            assert r_rec_reuse.status_code == 401

            # Log in with old_codes[1], regenerate recovery codes on /admin
            r_rec_2 = client.post(
                "/login/recovery",
                data={"recovery_code": old_codes[1], "csrf_token": rec_csrf2},
                follow_redirects=False,
            )
            assert r_rec_2.status_code == 303
            admin_csrf = _l3_csrf(client.get("/admin").text)
            r_regen = client.post(
                "/admin/mfa/regenerate",
                data={"csrf_token": admin_csrf, "current_password": pw},
                follow_redirects=False,
            )
            assert r_regen.status_code == 200
            assert r_regen.headers["cache-control"] == "no-store"
            assert "Copy All" in r_regen.text
            assert "Download .txt" in r_regen.text
            assert "data-codes-ack" in r_regen.text
            new_codes = _l3_extract_recovery_codes(r_regen.text)
            assert len(new_codes) == 10
            assert set(new_codes).isdisjoint(set(old_codes))
            assert len(_l3_query_all(db_path, "SELECT id FROM recovery_codes WHERE user_id = ? AND used_at IS NULL", (user_id,))) == 10

            # Prior unused code old_codes[2] is now invalid (401); new_codes[0] succeeds
            client.cookies.clear()
            assert _l3_login(client, "tc5_rec", pw).status_code == 303
            rec_csrf3 = _l3_csrf(client.get("/login/recovery").text)
            assert (
                client.post(
                    "/login/recovery",
                    data={"recovery_code": old_codes[2], "csrf_token": rec_csrf3},
                    follow_redirects=False,
                ).status_code
                == 401
            )
            assert (
                client.post(
                    "/login/recovery",
                    data={"recovery_code": new_codes[0], "csrf_token": rec_csrf3},
                    follow_redirects=False,
                ).status_code
                == 303
            )

            # Disabling MFA requires re-auth (wrong password -> 403), then clears all flags/codes
            disable_csrf = _l3_csrf(client.get("/admin").text)
            assert (
                client.post(
                    "/admin/mfa/disable",
                    data={"csrf_token": disable_csrf, "current_password": "wrong-password!"},
                    follow_redirects=False,
                ).status_code
                == 403
            )
            r_disable = client.post(
                "/admin/mfa/disable",
                data={"csrf_token": disable_csrf, "current_password": pw},
                follow_redirects=False,
            )
            assert r_disable.status_code == 303
            assert r_disable.headers["location"] == "/admin?notice=mfa_disabled"

            user_row = _l3_query_one(
                db_path,
                "SELECT mfa_enabled, totp_secret_enc, last_used_totp_step FROM users WHERE id = ?",
                (user_id,),
            )
            assert user_row is not None
            assert int(user_row["mfa_enabled"]) == 0
            assert user_row["totp_secret_enc"] is None
            assert user_row["last_used_totp_step"] is None
            assert _l3_query_all(db_path, "SELECT id FROM recovery_codes WHERE user_id = ?", (user_id,)) == []

            # Next login goes directly to / without MFA prompt
            client.cookies.clear()
            r_post_disable = _l3_login(client, "tc5_rec", pw)
            assert r_post_disable.status_code == 303
            assert r_post_disable.headers["location"] == "/"


# ---------------------------------------------------------------------------
# TC-6: / Strict Separation & Triage DB Mutations (SQLite WAL + ASGI)
# ---------------------------------------------------------------------------


class TestTC6DashboardSeparationAndMutations:
    def test_dashboard_three_zone_shell_separation_and_empty_inbox(
        self, tmp_path: Path
    ) -> None:
        db_path = tmp_path / "tc6_sep" / "asof.db"
        pw = "tc6-admin-strong-password!"
        app = main.create_app(_l3_settings(db_path))

        with TestClient(app) as client:
            _l3_seed_user(db_path, username="tc6_admin", password=pw)
            assert _l3_login(client, "tc6_admin", pw).status_code == 303

            resp = client.get("/")
            assert resp.status_code == 200
            assert resp.headers["cache-control"] == "no-store"
            assert resp.headers["pragma"] == "no-cache"

            # 3-zone shell present
            assert 'id="command-rail"' in resp.text
            assert 'id="main-content"' in resp.text
            assert 'class="live-timeline"' in resp.text

            # Empty discovery inbox message
            assert "No new unmonitored jobs reported." in resp.text

            # REQ-7: zero MFA/recovery/Host API Key controls or DOM selectors on /
            for pattern in _ADMIN_ONLY_SEPARATION_PATTERNS:
                assert re.search(pattern, resp.text, re.IGNORECASE) is None, (
                    f"Admin-only pattern {pattern!r} leaked onto authenticated /"
                )
            for selector in (
                "data-recovery-codes",
                "data-saved-confirmation",
                "data-mfa-confirm-btn",
                "new-host-api-key",
                "totp-manual-secret",
                "/admin/webhooks",
                "/admin/password",
            ):
                assert selector not in resp.text, f"Admin selector {selector!r} found on /"

    def test_adopt_mark_seen_mute_bounds_and_test_alert(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        db_path = tmp_path / "tc6_mutations" / "asof.db"
        pw = "tc6-mut-strong-password!"
        app = main.create_app(_l3_settings(db_path))
        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        webhook_url = "https://hooks.example.com/alerts/secret-path?tok=abc"
        signing_secret = "whsec_tc6_signing_secret"

        with TestClient(app) as client:
            user_id = _l3_seed_user(db_path, username="tc6_ops", password=pw)
            machine_id = _l3_execute(
                db_path,
                """
                INSERT INTO machines (machine_slug, display_name, os_info, first_seen_at, last_seen_at)
                VALUES ('host-alpha', 'Host Alpha', 'Linux', ?, ?)
                """,
                (now_iso, now_iso),
            )
            cand_wait_id = _l3_execute(
                db_path,
                """
                INSERT INTO discovered_candidates (
                    machine_id, job_slug, schedule_expr, state, first_detected_at, last_detected_at
                )
                VALUES (?, 'nightly-sync', '0 2 * * *', 'waiting_review', ?, ?)
                """,
                (machine_id, now_iso, now_iso),
            )
            cand_dismissed_id = _l3_execute(
                db_path,
                """
                INSERT INTO discovered_candidates (
                    machine_id, job_slug, schedule_expr, state, first_detected_at, last_detected_at
                )
                VALUES (?, 'old-job', '0 3 * * *', 'dismissed', ?, ?)
                """,
                (machine_id, now_iso, now_iso),
            )

            assert _l3_login(client, "tc6_ops", pw).status_code == 303
            csrf = _l3_csrf(client.get("/").text)

            # CR-02: invalid buffer hours rejected cleanly (422)
            for bad_buf in ("-1", "8761", "notanint"):
                r_bad = client.post(
                    "/jobs/adopt",
                    data={
                        "csrf_token": csrf,
                        "candidate_id": str(cand_wait_id),
                        "first_run_buffer_hrs": bad_buf,
                    },
                    follow_redirects=False,
                )
                assert r_bad.status_code == 422, f"Expected 422 for buffer={bad_buf}"

            # CR-02: non-waiting_review candidate rejected cleanly (404)
            r_dismissed = client.post(
                "/jobs/adopt",
                data={
                    "csrf_token": csrf,
                    "candidate_id": str(cand_dismissed_id),
                    "first_run_buffer_hrs": "12",
                },
                follow_redirects=False,
            )
            assert r_dismissed.status_code == 404

            # Valid adoption transitions waiting_review -> already_monitored and creates job row
            r_adopt = client.post(
                "/jobs/adopt",
                data={
                    "csrf_token": csrf,
                    "candidate_id": str(cand_wait_id),
                    "first_run_buffer_hrs": "48",
                },
                follow_redirects=False,
            )
            assert r_adopt.status_code == 303
            assert r_adopt.headers["location"] == "/"

            cand_row = _l3_query_one(db_path, "SELECT state FROM discovered_candidates WHERE id = ?", (cand_wait_id,))
            assert cand_row is not None and str(cand_row["state"]) == "already_monitored"
            job_row = _l3_query_one(
                db_path,
                "SELECT id, first_run_buffer_hrs, is_paused FROM jobs WHERE machine_id = ? AND job_slug = 'nightly-sync'",
                (machine_id,),
            )
            assert job_row is not None
            job_id = int(job_row["id"])
            assert int(job_row["first_run_buffer_hrs"]) == 48

            # Re-adopting already_monitored candidate fails cleanly (404)
            assert (
                client.post(
                    "/jobs/adopt",
                    data={
                        "csrf_token": csrf,
                        "candidate_id": str(cand_wait_id),
                        "first_run_buffer_hrs": "24",
                    },
                    follow_redirects=False,
                ).status_code
                == 404
            )

            # Seed a run and test POST /runs/{id}/mark-seen
            run_id = _l3_execute(
                db_path,
                """
                INSERT INTO runs (job_id, status, duration_ms, summary, started_at, recorded_at)
                VALUES (?, 'failed', 1200, 'Exit code 1', ?, ?)
                """,
                (job_id, now_iso, now_iso),
            )
            assert (
                client.post(
                    "/runs/999999/mark-seen",
                    data={"csrf_token": csrf},
                    follow_redirects=False,
                ).status_code
                == 404
            )
            r_seen = client.post(
                f"/runs/{run_id}/mark-seen",
                data={"csrf_token": csrf},
                follow_redirects=False,
            )
            assert r_seen.status_code == 303
            run_row = _l3_query_one(db_path, "SELECT seen_at, seen_by FROM runs WHERE id = ?", (run_id,))
            assert run_row is not None
            assert run_row["seen_at"] is not None
            assert int(run_row["seen_by"]) == user_id

            # CR-03: POST /alerts/mute enforces 1..168 hours bound
            for bad_hrs in ("0", "-5", "169", "abc"):
                r_bad_mute = client.post(
                    "/alerts/mute",
                    data={"csrf_token": csrf, "job_id": str(job_id), "hours": bad_hrs},
                    follow_redirects=False,
                )
                assert r_bad_mute.status_code == 422, f"Expected 422 for mute hours={bad_hrs}"

            r_mute = client.post(
                "/alerts/mute",
                data={"csrf_token": csrf, "job_id": str(job_id), "hours": "168"},
                follow_redirects=False,
            )
            assert r_mute.status_code == 303
            muted_row = _l3_query_one(db_path, "SELECT muted_until FROM jobs WHERE id = ?", (job_id,))
            assert muted_row is not None and muted_row["muted_until"] is not None

            # POST /alerts/test with no configured webhook -> alert_test=none
            r_none = client.post("/alerts/test", data={"csrf_token": csrf}, follow_redirects=False)
            assert r_none.status_code == 303
            assert r_none.headers["location"] == "/?alert_test=none"

            # Insert encrypted webhook & verify POST /alerts/test invokes deliver_webhook via MockTransport
            wh_id = _l3_execute(
                db_path,
                """
                INSERT INTO alert_webhooks (
                    label, url_enc, url_masked, signing_secret_enc, is_enabled, created_at
                )
                VALUES ('Primary', ?, ?, ?, 1, ?)
                """,
                (
                    security.encrypt_secret(webhook_url, _L3_SECRET, purpose="webhook"),
                    ssrf.mask_webhook_url(webhook_url),
                    security.encrypt_secret(signing_secret, _L3_SECRET, purpose="webhook_sig"),
                    now_iso,
                ),
            )

            async def fake_gai(
                self: Any, host: str, port: int, *args: Any, **kwargs: Any
            ) -> list[tuple[Any, ...]]:
                return [_make_addrinfo(_PUBLIC_IPV4, int(port))]

            _l3_patch_dns(monkeypatch, fake_gai)
            captured_requests: list[httpx.Request] = []

            def mock_handler(request: httpx.Request) -> httpx.Response:
                captured_requests.append(request)
                return httpx.Response(202)

            real_deliver = ssrf.deliver_webhook

            async def wrapped_deliver(*args: Any, **kwargs: Any) -> ssrf.WebhookDeliveryResult:
                kwargs["transport"] = httpx.MockTransport(mock_handler)
                return await real_deliver(*args, **kwargs)

            monkeypatch.setattr(dashboard_router, "deliver_webhook", wrapped_deliver)

            r_test = client.post("/alerts/test", data={"csrf_token": csrf}, follow_redirects=False)
            assert r_test.status_code == 303
            assert r_test.headers["location"] == "/?alert_test=ok"
            assert len(captured_requests) == 1
            req = captured_requests[0]
            assert str(req.url) == f"https://{_PUBLIC_IPV4}/alerts/secret-path?tok=abc"
            assert req.url.port in (None, 443)
            assert req.headers["Host"] == "hooks.example.com"
            assert req.extensions["sni_hostname"] == "hooks.example.com"
            expected_sig = ssrf.sign_webhook_payload(req.content, signing_secret)
            assert req.headers["X-ASOF-Signature-256"] == expected_sig

            wh_row = _l3_query_one(
                db_path,
                "SELECT last_test_status, last_test_at FROM alert_webhooks WHERE id = ?",
                (wh_id,),
            )
            assert wh_row is not None
            assert int(wh_row["last_test_status"]) == 202
            assert wh_row["last_test_at"] is not None


# ---------------------------------------------------------------------------
# TC-7: /admin RBAC, Re-auth Rate Limit, Keys, AEAD Webhooks, Settings, /wiki
# ---------------------------------------------------------------------------


class TestTC7AdminRbacKeysWebhooksSettingsAndWiki:
    def test_operator_role_denied_403_on_admin_get_and_post(self, tmp_path: Path) -> None:
        db_path = tmp_path / "tc7_rbac" / "asof.db"
        pw = "tc7-operator-strong-password!"
        app = main.create_app(_l3_settings(db_path))

        with TestClient(app) as client:
            _l3_seed_user(db_path, username="op_user", password=pw, role_id="operator")
            assert _l3_login(client, "op_user", pw).status_code == 303
            csrf = _l3_csrf(client.get("/").text)

            r_get = client.get("/admin", follow_redirects=False)
            assert r_get.status_code == 403
            assert r_get.headers["cache-control"] == "no-store"

            for path, payload in (
                ("/admin/password", {"current_password": pw, "new_password": "new-password-123!", "new_password_confirm": "new-password-123!"}),
                ("/admin/mfa/init", {"current_password": pw}),
                ("/admin/mfa/confirm", {"current_password": pw, "totp_code": "123456", "saved_confirmation": "true"}),
                ("/admin/mfa/regenerate", {"current_password": pw}),
                ("/admin/mfa/disable", {"current_password": pw}),
                ("/admin/keys", {"current_password": pw, "label": "k1", "machine_scope": ""}),
                ("/admin/keys/1/revoke", {"current_password": pw}),
                ("/admin/webhooks", {"label": "w1", "webhook_url": f"https://{_PUBLIC_IPV4}/hook"}),
                ("/admin/webhooks/1/test", {}),
                ("/admin/webhooks/1/delete", {}),
                ("/admin/settings", {"instance_name": "X", "display_timezone": "UTC", "default_first_run_buffer_hrs": "24", "default_mute_hours": "8"}),
            ):
                r_post = client.post(
                    path,
                    data={"csrf_token": csrf, **payload},
                    follow_redirects=False,
                )
                assert r_post.status_code == 403, f"Expected 403 on {path} for operator"

    def test_g2_d3_i01_admin_reauth_rate_limits_at_11th_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(security.time, "time", lambda: float(_L3_FIXED_TIME))
        db_path = tmp_path / "tc7_reauth" / "asof.db"
        pw = "tc7-reauth-strong-password!"
        app = main.create_app(_l3_settings(db_path))

        with TestClient(app) as client:
            user_id = _l3_seed_user(db_path, username="reauth_admin", password=pw)
            assert _l3_login(client, "reauth_admin", pw).status_code == 303
            csrf = _l3_csrf(client.get("/admin").text)

            for attempt in range(1, 11):
                resp = client.post(
                    "/admin/mfa/init",
                    data={"csrf_token": csrf, "current_password": "wrong-current-password"},
                    follow_redirects=False,
                )
                assert resp.status_code == 403, f"Expected 403 on attempt {attempt}"

            r_11th = client.post(
                "/admin/mfa/init",
                data={"csrf_token": csrf, "current_password": "wrong-current-password"},
                follow_redirects=False,
            )
            assert r_11th.status_code == 429
            assert r_11th.headers.get("retry-after") is not None
            assert int(r_11th.headers["retry-after"]) > 0

            bucket = _l3_query_one(
                db_path,
                "SELECT attempt_count FROM rate_limit_buckets WHERE bucket_key = ?",
                (f"admin_reauth:{user_id}:testclient",),
            )
            assert bucket is not None and int(bucket["attempt_count"]) == 10

    def test_cr03_admin_settings_validation_bounds_and_timezone(
        self, tmp_path: Path
    ) -> None:
        db_path = tmp_path / "tc7_settings" / "asof.db"
        pw = "tc7-settings-strong-password!"
        app = main.create_app(_l3_settings(db_path))

        with TestClient(app) as client:
            _l3_seed_user(db_path, username="set_admin", password=pw)
            assert _l3_login(client, "set_admin", pw).status_code == 303
            csrf = _l3_csrf(client.get("/admin").text)

            invalid_cases = [
                {"display_timezone": "Mars/Olympus_Mons"},
                {"display_timezone": "   "},
                {"default_first_run_buffer_hrs": "-1"},
                {"default_first_run_buffer_hrs": "8761"},
                {"default_mute_hours": "0"},
                {"default_mute_hours": "169"},
            ]
            for overrides in invalid_cases:
                payload = {
                    "csrf_token": csrf,
                    "instance_name": "Valid Deck",
                    "display_timezone": "UTC",
                    "default_first_run_buffer_hrs": "24",
                    "default_mute_hours": "8",
                    **overrides,
                }
                resp = client.post("/admin/settings", data=payload, follow_redirects=False)
                assert resp.status_code == 422, f"Expected 422 for {overrides}"

            # Valid settings update persists
            r_ok = client.post(
                "/admin/settings",
                data={
                    "csrf_token": csrf,
                    "instance_name": "Ops Deck",
                    "display_timezone": "Europe/London",
                    "default_first_run_buffer_hrs": "72",
                    "default_mute_hours": "12",
                },
                follow_redirects=False,
            )
            assert r_ok.status_code == 303
            row = _l3_query_one(
                db_path,
                "SELECT instance_name, display_timezone, default_first_run_buffer_hrs, default_mute_hours FROM instance_settings WHERE id = 1",
            )
            assert row is not None
            assert str(row["instance_name"]) == "Ops Deck"
            assert str(row["display_timezone"]) == "Europe/London"
            assert int(row["default_first_run_buffer_hrs"]) == 72
            assert int(row["default_mute_hours"]) == 12

    def test_host_api_keys_once_aead_webhooks_wiki_and_no_store_headers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        db_path = tmp_path / "tc7_keys_wh" / "asof.db"
        pw = "tc7-keys-strong-password!"
        app = main.create_app(_l3_settings(db_path))
        secret_url = "https://hooks.example.com/services/T99/SUPER_SECRET_HOOK?token=XYZ987"
        signing_secret = "whsec_tc7_super_secret_value"

        async def fake_gai(
            self: Any, host: str, port: int, *args: Any, **kwargs: Any
        ) -> list[tuple[Any, ...]]:
            return [_make_addrinfo(_PUBLIC_IPV4, int(port))]

        _l3_patch_dns(monkeypatch, fake_gai)

        with TestClient(app) as client:
            user_id = _l3_seed_user(db_path, username="kw_admin", password=pw)
            assert _l3_login(client, "kw_admin", pw).status_code == 303
            csrf = _l3_csrf(client.get("/admin").text)

            # 1. Host API Key shown once, hashed at rest, rotation warning when >=90d, revoke sets revoked_at
            r_key = client.post(
                "/admin/keys",
                data={
                    "csrf_token": csrf,
                    "current_password": pw,
                    "label": "cron-node-01",
                    "machine_scope": "",
                },
                follow_redirects=False,
            )
            assert r_key.status_code == 200
            assert r_key.headers["cache-control"] == "no-store"
            raw_key = _l3_extract_new_api_key(r_key.text)
            assert _L3_HOST_KEY_RE.fullmatch(raw_key)

            raw_db = _l3_raw_db_bytes(db_path)
            assert raw_key.encode("utf-8") not in raw_db

            key_row = _l3_query_one(db_path, "SELECT id, key_prefix, key_hash, revoked_at FROM host_api_keys WHERE label = 'cron-node-01'")
            assert key_row is not None
            key_id = int(key_row["id"])
            assert raw_key != str(key_row["key_hash"])
            assert key_row["revoked_at"] is None

            # Subsequent GET /admin does NOT re-display the full secret key
            r_admin_after = client.get("/admin")
            assert r_admin_after.status_code == 200
            assert raw_key not in r_admin_after.text
            assert f"asof_hk_{key_row['key_prefix']}_" in r_admin_after.text
            assert "Active" in r_admin_after.text

            # Seed an aged key (>=90 days) and verify rotation warning badge appears
            old_created = (datetime.now(timezone.utc) - timedelta(days=91)).isoformat().replace("+00:00", "Z")
            old_prefix, old_raw = security.generate_host_api_key()
            _l3_execute(
                db_path,
                """
                INSERT INTO host_api_keys (label, key_prefix, key_hash, machine_scope, created_by, created_at)
                VALUES ('aged-node-90d', ?, ?, NULL, ?, ?)
                """,
                (old_prefix, security.hash_host_api_key(old_raw, _L3_SECRET), user_id, old_created),
            )
            r_admin_aged = client.get("/admin")
            assert r_admin_aged.status_code == 200
            assert "Rotate" in r_admin_aged.text
            assert "90d" in r_admin_aged.text

            # Revoke sets revoked_at
            r_revoke = client.post(
                f"/admin/keys/{key_id}/revoke",
                data={"csrf_token": csrf, "current_password": pw},
                follow_redirects=False,
            )
            assert r_revoke.status_code == 303
            revoked_row = _l3_query_one(db_path, "SELECT revoked_at FROM host_api_keys WHERE id = ?", (key_id,))
            assert revoked_row is not None and revoked_row["revoked_at"] is not None

            # 2. Webhook saved via /admin is AEAD-encrypted at rest and masked when rendered
            r_wh = client.post(
                "/admin/webhooks",
                data={
                    "csrf_token": csrf,
                    "label": "Ops Hook",
                    "webhook_url": secret_url,
                    "signing_secret": signing_secret,
                },
                follow_redirects=False,
            )
            assert r_wh.status_code == 303
            assert r_wh.headers["location"] == "/admin?notice=webhook_saved"

            wh_row = _l3_query_one(
                db_path,
                "SELECT url_enc, url_masked, signing_secret_enc FROM alert_webhooks WHERE label = 'Ops Hook'",
            )
            assert wh_row is not None
            assert str(wh_row["url_masked"]) == "https://hooks.example.com/***"
            assert secret_url not in str(wh_row["url_enc"])
            assert "SUPER_SECRET_HOOK" not in str(wh_row["url_enc"])
            assert signing_secret not in str(wh_row["signing_secret_enc"])
            assert security.decrypt_secret(str(wh_row["url_enc"]), _L3_SECRET, purpose="webhook") == secret_url
            assert security.decrypt_secret(str(wh_row["signing_secret_enc"]), _L3_SECRET, purpose="webhook_sig") == signing_secret

            raw_db_wh = _l3_raw_db_bytes(db_path)
            assert b"SUPER_SECRET_HOOK" not in raw_db_wh
            assert b"XYZ987" not in raw_db_wh
            assert signing_secret.encode("utf-8") not in raw_db_wh

            r_admin_wh = client.get("/admin")
            assert r_admin_wh.status_code == 200
            assert "https://hooks.example.com/***" in r_admin_wh.text
            assert "SUPER_SECRET_HOOK" not in r_admin_wh.text
            assert "XYZ987" not in r_admin_wh.text

            # 3. /wiki renders all 11 canonical labels and Signal Blue badge styling for 401/403/413/429
            r_wiki = client.get("/wiki")
            assert r_wiki.status_code == 200
            assert r_wiki.headers["cache-control"] == "no-store"
            assert r_wiki.headers["pragma"] == "no-cache"
            for key, canonical in labels.LABELS.items():
                assert canonical in r_wiki.text, f"/wiki missing canonical label {key}: {canonical}"
            for status_text in ("401 Unauthorized", "403 Forbidden", "413 Payload Too Large", "429 Rate Limited"):
                assert f'<span class="badge badge--alert">{status_text}</span>' in r_wiki.text

            # Verify badge--alert maps to Signal Blue tokens (not red/rose)
            app_css = _strip_css_comments(_APP_CSS.read_text(encoding="utf-8"))
            tokens_css = _strip_css_comments(_TOKENS_CSS.read_text(encoding="utf-8"))
            badge_alert_block = _extract_css_block(app_css, ".badge--alert {")
            assert "var(--asof-status-alert-tint)" in badge_alert_block
            assert "var(--asof-status-alert-text)" in badge_alert_block
            assert "var(--asof-status-alert-border)" in badge_alert_block
            dark_vars = _extract_css_vars(_extract_css_block(tokens_css, '[data-theme="dark"]'))
            light_vars = _extract_css_vars(_extract_css_block(tokens_css, '[data-theme="light"]'))
            assert dark_vars["--asof-status-alert"].upper() == "#60A5FA"
            assert light_vars["--asof-status-alert"].upper() == "#1D4ED8"

            # 4. Cache-Control: no-store on /, /admin, /wiki, /logout (CF-P1B2-04)
            assert client.get("/").headers["cache-control"] == "no-store"
            r_logout = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
            assert r_logout.status_code == 303
            assert r_logout.headers["cache-control"] == "no-store"
            assert r_logout.headers["pragma"] == "no-cache"

    @pytest.mark.parametrize(
        "mutation_sql",
        [
            "UPDATE users SET is_active = 0 WHERE id = ?",
            "UPDATE users SET mfa_enabled = 0 WHERE id = ?",
        ],
    )
    def test_cf_p1b2_04_post_login_mfa_concurrent_deactivation_and_disable(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        mutation_sql: str,
    ) -> None:
        monkeypatch.setattr(security.time, "time", lambda: float(_L3_FIXED_TIME))
        db_path = tmp_path / "tc7_mfa_race" / "asof.db"
        pw = "tc7-mfa-race-strong-password!"
        totp_secret = security.generate_totp_secret()
        totp_code = _l3_totp_at(totp_secret, _L3_FIXED_TIME)
        app = main.create_app(_l3_settings(db_path))

        with TestClient(app) as client:
            user_id = _l3_seed_user(
                db_path,
                username="race_user",
                password=pw,
                mfa_enabled=1,
                totp_secret=totp_secret,
            )
            assert _l3_login(client, "race_user", pw).status_code == 303
            pending_raw = client.cookies.get(security.SESSION_COOKIE_NAME)
            assert pending_raw is not None
            pending_id = security.hash_session_token(pending_raw)
            csrf = _l3_csrf(client.get("/login/mfa").text)

            orig_write_tx = app.state.db.write_tx
            injected = False

            @asynccontextmanager
            async def _mutating_write_tx():
                nonlocal injected
                async with orig_write_tx() as conn:
                    if not injected:
                        injected = True
                        conn.execute(mutation_sql, (user_id,))
                    yield conn

            app.state.db.write_tx = _mutating_write_tx

            resp = client.post(
                "/login/mfa",
                data={"code": totp_code, "csrf_token": csrf},
                follow_redirects=False,
            )
            assert injected is True
            assert resp.status_code == 303
            assert resp.headers["location"] == "/login"
            cleared = _l3_cookie_headers(resp, security.SESSION_COOKIE_NAME)
            assert cleared and ("max-age=0" in cleared[0].lower() or '=""' in cleared[0])
            assert _l3_query_one(db_path, "SELECT id FROM sessions WHERE id = ?", (pending_id,)) is None
            assert _l3_query_all(db_path, "SELECT id FROM sessions WHERE auth_stage = 'authenticated'") == []
            u_row = _l3_query_one(db_path, "SELECT last_used_totp_step FROM users WHERE id = ?", (user_id,))
            assert u_row is not None and u_row["last_used_totp_step"] is None


# ---------------------------------------------------------------------------
# TC-8 & G2-D4-I-01: End-to-End SSRF Webhook Rejection & IPv6 Pinning
# ---------------------------------------------------------------------------


class TestTC8EndToEndSsrfAndIpv6Pinning:
    @pytest.mark.parametrize(
        "blocked_ip",
        [
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "fc00::1",
            "::ffff:169.254.169.254",
        ],
    )
    def test_admin_webhook_rejects_unconditionally_blocked_ips_even_when_private_allowed(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        blocked_ip: str,
    ) -> None:
        db_path = tmp_path / "tc8_block" / "asof.db"
        pw = "tc8-ssrf-strong-password!"
        app = main.create_app(_l3_settings(db_path, allow_private_webhooks=True))

        async def fake_gai(
            self: Any, host: str, port: int, *args: Any, **kwargs: Any
        ) -> list[tuple[Any, ...]]:
            return [_make_addrinfo(blocked_ip, int(port))]

        _l3_patch_dns(monkeypatch, fake_gai)

        with TestClient(app) as client:
            _l3_seed_user(db_path, username="ssrf_admin", password=pw)
            assert _l3_login(client, "ssrf_admin", pw).status_code == 303
            csrf = _l3_csrf(client.get("/admin").text)

            r_lit = client.post(
                "/admin/webhooks",
                data={
                    "csrf_token": csrf,
                    "label": "Blocked Literal",
                    "webhook_url": f"https://{_format_literal_host(blocked_ip)}/hook",
                },
                follow_redirects=False,
            )
            assert r_lit.status_code == 400

            r_dns = client.post(
                "/admin/webhooks",
                data={
                    "csrf_token": csrf,
                    "label": "Blocked DNS",
                    "webhook_url": "https://rebind.example.com/hook",
                },
                follow_redirects=False,
            )
            assert r_dns.status_code == 400
            assert _l3_query_all(db_path, "SELECT id FROM alert_webhooks") == []

    def test_rfc1918_10_0_0_5_toggle_dns_rebinding_redirect_trust_env_and_ipv6_pin(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        pw = "tc8-toggle-strong-password!"

        # Part A: 10.0.0.5 blocked when ASOF_ALLOW_PRIVATE_WEBHOOKS=false
        db_false = tmp_path / "tc8_priv_false" / "asof.db"
        app_false = main.create_app(_l3_settings(db_false, allow_private_webhooks=False))
        with TestClient(app_false) as client_false:
            _l3_seed_user(db_false, username="p_admin", password=pw)
            assert _l3_login(client_false, "p_admin", pw).status_code == 303
            csrf_f = _l3_csrf(client_false.get("/admin").text)
            r_priv_blocked = client_false.post(
                "/admin/webhooks",
                data={
                    "csrf_token": csrf_f,
                    "label": "Internal RFC1918",
                    "webhook_url": "https://10.0.0.5/hook",
                },
                follow_redirects=False,
            )
            assert r_priv_blocked.status_code == 400
            assert _l3_query_all(db_false, "SELECT id FROM alert_webhooks") == []

        # Part B: 10.0.0.5 allowed when ASOF_ALLOW_PRIVATE_WEBHOOKS=true + IPv6 pinning e2e
        db_true = tmp_path / "tc8_priv_true" / "asof.db"
        app_true = main.create_app(_l3_settings(db_true, allow_private_webhooks=True))
        ipv6_url = f"https://[{_PUBLIC_IPV6}]:8443/hook"
        ipv6_secret = "whsec_tc8_ipv6_hmac_secret"

        with TestClient(app_true) as client_true:
            _l3_seed_user(db_true, username="p_admin", password=pw)
            assert _l3_login(client_true, "p_admin", pw).status_code == 303
            csrf_t = _l3_csrf(client_true.get("/admin").text)

            r_priv_ok = client_true.post(
                "/admin/webhooks",
                data={
                    "csrf_token": csrf_t,
                    "label": "Internal RFC1918",
                    "webhook_url": "https://10.0.0.5/hook",
                },
                follow_redirects=False,
            )
            assert r_priv_ok.status_code == 303
            assert r_priv_ok.headers["location"] == "/admin?notice=webhook_saved"

            r_v6_save = client_true.post(
                "/admin/webhooks",
                data={
                    "csrf_token": csrf_t,
                    "label": "IPv6 Hook",
                    "webhook_url": ipv6_url,
                    "signing_secret": ipv6_secret,
                },
                follow_redirects=False,
            )
            assert r_v6_save.status_code == 303
            v6_row = _l3_query_one(
                db_true,
                "SELECT id, url_masked FROM alert_webhooks WHERE label = 'IPv6 Hook'",
            )
            assert v6_row is not None
            v6_id = int(v6_row["id"])
            assert str(v6_row["url_masked"]) == f"https://[{_PUBLIC_IPV6}]:8443/***"

            captured_v6: list[httpx.Request] = []
            seen_client_kwargs: list[dict[str, Any]] = []
            real_async_client = httpx.AsyncClient

            class _SpyAsyncClient(real_async_client):
                def __init__(self, *args: Any, **kwargs: Any) -> None:
                    seen_client_kwargs.append(dict(kwargs))
                    super().__init__(*args, **kwargs)

            def v6_handler(request: httpx.Request) -> httpx.Response:
                captured_v6.append(request)
                return httpx.Response(204)

            real_deliver = ssrf.deliver_webhook

            async def wrapped_admin_deliver(*args: Any, **kwargs: Any) -> ssrf.WebhookDeliveryResult:
                kwargs["transport"] = httpx.MockTransport(v6_handler)
                return await real_deliver(*args, **kwargs)

            monkeypatch.setattr(ssrf.httpx, "AsyncClient", _SpyAsyncClient)
            monkeypatch.setattr(admin_router, "deliver_webhook", wrapped_admin_deliver)

            r_v6_test = client_true.post(
                f"/admin/webhooks/{v6_id}/test",
                data={"csrf_token": csrf_t},
                follow_redirects=False,
            )
            assert r_v6_test.status_code == 303
            assert r_v6_test.headers["location"] == "/admin?notice=webhook_tested"
            assert len(captured_v6) == 1
            v6_req = captured_v6[0]
            assert str(v6_req.url) == f"https://[{_PUBLIC_IPV6}]:8443/hook"
            assert v6_req.headers["Host"] == f"[{_PUBLIC_IPV6}]:8443"
            assert v6_req.extensions["sni_hostname"] == _PUBLIC_IPV6
            assert v6_req.headers["X-ASOF-Signature-256"] == ssrf.sign_webhook_payload(
                v6_req.content, ipv6_secret
            )
            assert seen_client_kwargs[-1]["trust_env"] is False
            assert seen_client_kwargs[-1]["follow_redirects"] is False

            # Part C: 302 redirect from webhook target is blocked (400) and never followed
            redirect_calls = 0

            def redirect_handler(request: httpx.Request) -> httpx.Response:
                nonlocal redirect_calls
                redirect_calls += 1
                return httpx.Response(
                    302,
                    headers={"Location": "https://127.0.0.1/internal"},
                )

            async def wrapped_redirect_deliver(*args: Any, **kwargs: Any) -> ssrf.WebhookDeliveryResult:
                kwargs["transport"] = httpx.MockTransport(redirect_handler)
                return await real_deliver(*args, **kwargs)

            monkeypatch.setattr(admin_router, "deliver_webhook", wrapped_redirect_deliver)
            r_redir = client_true.post(
                f"/admin/webhooks/{v6_id}/test",
                data={"csrf_token": csrf_t},
                follow_redirects=False,
            )
            assert r_redir.status_code == 400
            assert "redirect" in r_redir.text.lower()
            assert redirect_calls == 1

    async def test_dns_rebinding_single_resolution_and_default_transport_trust_env_false(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        loop = asyncio.get_running_loop()
        dns_calls = 0

        async def rebind_gai(
            host: str, port: int, *args: Any, **kwargs: Any
        ) -> list[tuple[Any, ...]]:
            nonlocal dns_calls
            dns_calls += 1
            if dns_calls == 1:
                return [_make_addrinfo(_PUBLIC_IPV4, int(port))]
            return [_make_addrinfo("169.254.169.254", int(port))]

        monkeypatch.setattr(loop, "getaddrinfo", rebind_gai)
        captured: list[httpx.Request] = []
        transport_kwargs: list[dict[str, Any]] = []
        real_transport = httpx.AsyncHTTPTransport

        class _SpyTransport(real_transport):
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                transport_kwargs.append(dict(kwargs))
                super().__init__(*args, **kwargs)

            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                captured.append(request)
                return httpx.Response(200)

        monkeypatch.setattr(ssrf.httpx, "AsyncHTTPTransport", _SpyTransport)

        result = await ssrf.deliver_webhook(
            "https://rebind-test.example.com/hook",
            {"event": "rebinding_check"},
        )
        assert dns_calls == 1
        assert result.ok is True
        assert result.pinned_ip == _PUBLIC_IPV4
        assert transport_kwargs == [{"trust_env": False}]
        assert len(captured) == 1
        assert str(captured[0].url) == f"https://{_PUBLIC_IPV4}/hook"
        assert captured[0].url.port in (None, 443)
        assert captured[0].headers["Host"] == "rebind-test.example.com"
        assert captured[0].extensions["sni_hostname"] == "rebind-test.example.com"


# ---------------------------------------------------------------------------
# Phase 2 SL-2 Regression Guards (CF-P2B1-01 / CF-P2B1-03)
# ---------------------------------------------------------------------------


class TestP2B1RegressionGuards:
    def test_cf_p2b1_01_admin_webhook_url_placeholder_https(
        self, tmp_path: Path
    ) -> None:
        from html.parser import HTMLParser

        class _WebhookInputParser(HTMLParser):
            def __init__(self) -> None:
                super().__init__()
                self.matches: list[dict[str, str | None]] = []

            def handle_starttag(
                self, tag: str, attrs: list[tuple[str, str | None]]
            ) -> None:
                if tag.lower() != "input":
                    return
                attr_map = {k.lower(): v for k, v in attrs}
                if attr_map.get("id") == "wh-url":
                    self.matches.append(attr_map)

        db_path = tmp_path / "cf_p2b1_01" / "asof.db"
        pw = "p2b1-01-strong-password!"
        app = main.create_app(_l3_settings(db_path))

        with TestClient(app) as client:
            _l3_seed_user(db_path, username="p2b1_admin", password=pw)
            assert _l3_login(client, "p2b1_admin", pw).status_code == 303

            resp = client.get("/admin")
            assert resp.status_code == 200

            parser = _WebhookInputParser()
            parser.feed(resp.text)
            assert len(parser.matches) == 1
            inp = parser.matches[0]
            assert inp.get("type") == "url"
            assert inp.get("name") == "webhook_url"
            placeholder = inp.get("placeholder")
            assert placeholder == "https://hooks.example.com/alerts"
            assert placeholder.startswith("https://")

    def test_cf_p2b1_03_mfa_confirm_guards_already_enabled_and_inactive(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(security.time, "time", lambda: float(_L3_FIXED_TIME))
        pw = "p2b1-03-strong-password!"
        now_dt = datetime.fromtimestamp(_L3_FIXED_TIME, tz=timezone.utc)
        now_iso = now_dt.isoformat().replace("+00:00", "Z")
        exp_iso = (now_dt + timedelta(hours=24)).isoformat().replace("+00:00", "Z")

        # Part A: mfa_enabled == 1 returns 400 without revoking other sessions or duplicating audit_logs
        db_enabled = tmp_path / "cf_p2b1_03_enabled" / "asof.db"
        totp_secret = security.generate_totp_secret()
        app_enabled = main.create_app(_l3_settings(db_enabled))

        with TestClient(app_enabled) as client:
            user_id = _l3_seed_user(
                db_enabled,
                username="mfa_on_admin",
                password=pw,
                mfa_enabled=1,
                totp_secret=totp_secret,
            )
            assert _l3_login(client, "mfa_on_admin", pw).status_code == 303
            mfa_csrf = _l3_csrf(client.get("/login/mfa").text)
            r_mfa = client.post(
                "/login/mfa",
                data={
                    "code": _l3_totp_at(totp_secret, _L3_FIXED_TIME),
                    "csrf_token": mfa_csrf,
                },
                follow_redirects=False,
            )
            assert r_mfa.status_code == 303

            second_sess_id = security.hash_session_token("synthetic-peer-session-enabled")
            _l3_execute(
                db_enabled,
                """
                INSERT INTO sessions (id, user_id, csrf_token, auth_stage, ip_hash, created_at, expires_at, last_seen_at)
                VALUES (?, ?, ?, 'authenticated', NULL, ?, ?, ?)
                """,
                (second_sess_id, user_id, "b" * 64, now_iso, exp_iso, now_iso),
            )
            before_row = _l3_query_one(
                db_enabled,
                "SELECT COUNT(*) AS cnt FROM audit_logs WHERE event_type = 'mfa_enabled'",
            )
            assert before_row is not None
            before_count = int(before_row["cnt"])

            # Advance one TOTP step so the submitted code is a newer valid step
            monkeypatch.setattr(security.time, "time", lambda: float(_L3_FIXED_TIME + 30))
            csrf = _l3_csrf(client.get("/admin").text)
            newer_code = _l3_totp_at(totp_secret, _L3_FIXED_TIME + 30)

            r_confirm = client.post(
                "/admin/mfa/confirm",
                data={
                    "csrf_token": csrf,
                    "current_password": pw,
                    "totp_code": newer_code,
                    "saved_confirmation": "true",
                },
                follow_redirects=False,
            )
            assert r_confirm.status_code == 400
            assert "already enabled" in r_confirm.text.lower()
            assert _l3_query_one(db_enabled, "SELECT id FROM sessions WHERE id = ?", (second_sess_id,)) is not None
            after_row = _l3_query_one(
                db_enabled,
                "SELECT COUNT(*) AS cnt FROM audit_logs WHERE event_type = 'mfa_enabled'",
            )
            assert after_row is not None
            assert int(after_row["cnt"]) == before_count

        # Part B: is_active == 0 inside write_tx returns 403 without revoking or logging
        monkeypatch.setattr(security.time, "time", lambda: float(_L3_FIXED_TIME))
        db_inactive = tmp_path / "cf_p2b1_03_inactive" / "asof.db"
        totp_secret_2 = security.generate_totp_secret()
        app_inactive = main.create_app(_l3_settings(db_inactive))

        with TestClient(app_inactive) as client2:
            user_id_2 = _l3_seed_user(
                db_inactive,
                username="inactive_race_admin",
                password=pw,
                mfa_enabled=0,
                totp_secret=totp_secret_2,
                is_active=1,
            )
            assert _l3_login(client2, "inactive_race_admin", pw).status_code == 303
            second_sess_id_2 = security.hash_session_token("synthetic-peer-session-inactive")
            _l3_execute(
                db_inactive,
                """
                INSERT INTO sessions (id, user_id, csrf_token, auth_stage, ip_hash, created_at, expires_at, last_seen_at)
                VALUES (?, ?, ?, 'authenticated', NULL, ?, ?, ?)
                """,
                (second_sess_id_2, user_id_2, "c" * 64, now_iso, exp_iso, now_iso),
            )
            csrf2 = _l3_csrf(client2.get("/admin").text)
            valid_code_2 = _l3_totp_at(totp_secret_2, _L3_FIXED_TIME)

            orig_write_tx = app_inactive.state.db.write_tx
            injected = False

            @asynccontextmanager
            async def _deactivate_write_tx():
                nonlocal injected
                async with orig_write_tx() as conn:
                    if not injected:
                        injected = True
                        conn.execute("UPDATE users SET is_active = 0 WHERE id = ?", (user_id_2,))
                    yield conn

            app_inactive.state.db.write_tx = _deactivate_write_tx

            r_inactive = client2.post(
                "/admin/mfa/confirm",
                data={
                    "csrf_token": csrf2,
                    "current_password": pw,
                    "totp_code": valid_code_2,
                    "saved_confirmation": "true",
                },
                follow_redirects=False,
            )
            assert injected is True
            assert r_inactive.status_code == 403
            assert _l3_query_one(db_inactive, "SELECT id FROM sessions WHERE id = ?", (second_sess_id_2,)) is not None
            audit_row_2 = _l3_query_one(
                db_inactive,
                "SELECT COUNT(*) AS cnt FROM audit_logs WHERE event_type = 'mfa_enabled'",
            )
            assert audit_row_2 is not None
            assert int(audit_row_2["cnt"]) == 0
            u_row_2 = _l3_query_one(db_inactive, "SELECT mfa_enabled FROM users WHERE id = ?", (user_id_2,))
            assert u_row_2 is not None and int(u_row_2["mfa_enabled"]) == 0


