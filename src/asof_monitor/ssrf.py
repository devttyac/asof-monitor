"""SSRF-safe webhook URL validation, DNS pinning, masking, signing, and delivery.

Enforces HTTPS-only targets, rejects embedded credentials and redirects,
unwraps IPv4-mapped IPv6 addresses, blocks loopback/unspecified/link-local/
cloud-metadata/CGNAT/ULA/multicast/reserved ranges unconditionally, resolves
hostnames exactly once (fail-closed across every returned A/AAAA record), and
pins outbound delivery to the validated literal IP while preserving the ``Host``
header and TLS SNI hostname extension.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import math
import socket
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

__all__ = [
    "PinnedWebhookTarget",
    "WebhookBlockedError",
    "WebhookDeliveryError",
    "WebhookDeliveryResult",
    "deliver_webhook",
    "mask_webhook_url",
    "sign_webhook_payload",
    "validate_and_pin_url",
]

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_DEFAULT_HTTPS_PORT = 443
_USER_AGENT = "ASOF-Monitor-Webhook/1.0"
_SIGNATURE_HEADER = "X-ASOF-Signature-256"
_MASKED_FALLBACK_URL = "https://***/***"

# Always blocked, even when allow_private_webhooks=True.
_UNCONDITIONALLY_BLOCKED_NETWORKS: tuple[IPNetwork, ...] = (
    # IPv4
    ipaddress.ip_network("0.0.0.0/8"),  # unspecified / "this network"
    ipaddress.ip_network("127.0.0.0/8"),  # loopback
    ipaddress.ip_network("169.254.0.0/16"),  # link-local & cloud metadata
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT / shared address space
    ipaddress.ip_network("224.0.0.0/4"),  # multicast
    ipaddress.ip_network("240.0.0.0/4"),  # future reserved & broadcast
    # IPv6
    ipaddress.ip_network("::/96"),  # unspecified (::/128), loopback (::1/128), IPv4-compat
    ipaddress.ip_network("64:ff9b::/96"),  # NAT64 well-known prefix
    ipaddress.ip_network("64:ff9b:1::/48"),  # NAT64 local-use prefix
    ipaddress.ip_network("2001::/32"),  # Teredo tunneling
    ipaddress.ip_network("2002::/16"),  # 6to4 tunneling
    ipaddress.ip_network("fc00::/7"),  # unique local addresses (ULA)
    ipaddress.ip_network("fe80::/10"),  # link-local
    ipaddress.ip_network("fec0::/10"),  # deprecated site-local
    ipaddress.ip_network("ff00::/8"),  # multicast
)

# RFC 1918 private networks: blocked by default, permitted when allow_private_webhooks=True.
_RFC1918_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


class WebhookBlockedError(ValueError):
    """Raised when a webhook URL, DNS answer, IP range, or redirect violates SSRF policy."""


class WebhookDeliveryError(RuntimeError):
    """Raised on transport, timeout, or unexpected webhook delivery failures."""


@dataclass(frozen=True, slots=True)
class PinnedWebhookTarget:
    """Validated HTTPS webhook destination pinned to a single resolved literal IP."""

    original_url: str
    pinned_url: str
    original_host: str
    host_header: str
    pinned_ip: str
    port: int
    scheme: str


@dataclass(frozen=True, slots=True)
class WebhookDeliveryResult:
    """Result metadata returned from a webhook POST attempt."""

    status_code: int
    ok: bool
    pinned_ip: str


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _parse_and_normalize_ip(raw_ip: str) -> IPAddress | None:
    """Parse ``raw_ip``, reject zone IDs, and unwrap IPv4-mapped IPv6 addresses."""
    if not isinstance(raw_ip, str) or not raw_ip or "%" in raw_ip:
        return None
    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        return None

    if isinstance(addr, ipaddress.IPv6Address):
        if addr.scope_id is not None:
            return None
        if addr.ipv4_mapped is not None:
            return addr.ipv4_mapped

    return addr


def _is_normalized_ip_allowed(
    addr: IPAddress,
    *,
    allow_private_webhooks: bool = False,
) -> bool:
    """Return True if an already-normalized IP address satisfies SSRF rules."""
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.scope_id is not None or addr.ipv4_mapped is not None:
            return False
        if addr.sixtofour is not None or addr.teredo is not None:
            return False

    if addr.is_multicast:
        return False

    for network in _UNCONDITIONALLY_BLOCKED_NETWORKS:
        if addr.version == network.version and addr in network:
            return False

    if not allow_private_webhooks:
        for network in _RFC1918_NETWORKS:
            if addr.version == network.version and addr in network:
                return False

    return True


def _is_ip_allowed(raw_ip: str, *, allow_private_webhooks: bool = False) -> bool:
    """Validate a raw IP string against SSRF policy (unwraps IPv4-mapped IPv6)."""
    addr = _parse_and_normalize_ip(raw_ip)
    if addr is None:
        return False
    return _is_normalized_ip_allowed(addr, allow_private_webhooks=allow_private_webhooks)


def _try_parse_literal_ip(hostname: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(hostname)
    except ValueError:
        return None


def _build_host_header(hostname: str, *, is_ipv6_literal: bool, port: int) -> str:
    host_display = f"[{hostname}]" if is_ipv6_literal else hostname
    if port != _DEFAULT_HTTPS_PORT:
        return f"{host_display}:{port}"
    return host_display


async def validate_and_pin_url(
    url: str,
    *,
    allow_private_webhooks: bool = False,
) -> PinnedWebhookTarget:
    """Validate a webhook URL and pin it to a single resolved literal IP address."""
    if not isinstance(url, str):
        raise WebhookBlockedError("Webhook URL must be a string.")
    if _has_control_chars(url):
        raise WebhookBlockedError("Webhook URL contains forbidden control characters.")

    cleaned = url.strip()
    if not cleaned:
        raise WebhookBlockedError("Webhook URL must not be empty.")

    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise WebhookBlockedError("Webhook URL could not be parsed.") from exc

    if parsed.scheme != "https":
        raise WebhookBlockedError("Webhook URL must use the https scheme.")

    if not parsed.netloc:
        raise WebhookBlockedError("Webhook URL must include a hostname.")

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise WebhookBlockedError("Webhook URL must not contain embedded credentials.")

    hostname = parsed.hostname
    if not hostname:
        raise WebhookBlockedError("Webhook URL must include a valid hostname.")

    if "%" in hostname or "\\" in hostname or any(ch.isspace() for ch in hostname):
        raise WebhookBlockedError("Webhook URL hostname contains forbidden characters.")

    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise WebhookBlockedError("Webhook URL contains an invalid port.") from exc

    port = _DEFAULT_HTTPS_PORT if parsed_port is None else parsed_port
    if not (1 <= port <= 65535):
        raise WebhookBlockedError("Webhook URL port must be between 1 and 65535.")

    literal_ip = _try_parse_literal_ip(hostname)
    if literal_ip is not None:
        normalized_ip = _parse_and_normalize_ip(hostname)
        if normalized_ip is None or not _is_normalized_ip_allowed(
            normalized_ip,
            allow_private_webhooks=allow_private_webhooks,
        ):
            raise WebhookBlockedError("Webhook target IP address is blocked by SSRF policy.")
        selected_ip = normalized_ip
        is_ipv6_literal = isinstance(literal_ip, ipaddress.IPv6Address)
    else:
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise WebhookBlockedError("Webhook hostname could not be resolved.") from exc

        if not infos:
            raise WebhookBlockedError("Webhook hostname resolved to no IP addresses.")

        normalized_ips: list[IPAddress] = []
        for info in infos:
            sockaddr = info[4]
            if not sockaddr or not isinstance(sockaddr[0], str):
                raise WebhookBlockedError("Webhook hostname returned an invalid DNS record.")
            addr = _parse_and_normalize_ip(sockaddr[0])
            if addr is None or not _is_normalized_ip_allowed(
                addr,
                allow_private_webhooks=allow_private_webhooks,
            ):
                raise WebhookBlockedError(
                    "Webhook hostname resolved to a disallowed IP address."
                )
            normalized_ips.append(addr)

        selected_ip = normalized_ips[0]
        is_ipv6_literal = False

    pinned_ip = str(selected_ip)
    path = parsed.path if parsed.path else "/"
    if not path.startswith("/"):
        path = f"/{path}"
    path_and_query = f"{path}?{parsed.query}" if parsed.query else path

    if selected_ip.version == 6:
        pinned_url = f"https://[{pinned_ip}]:{port}{path_and_query}"
    else:
        pinned_url = f"https://{pinned_ip}:{port}{path_and_query}"

    host_header = _build_host_header(
        hostname,
        is_ipv6_literal=is_ipv6_literal,
        port=port,
    )

    return PinnedWebhookTarget(
        original_url=cleaned,
        pinned_url=pinned_url,
        original_host=hostname,
        host_header=host_header,
        pinned_ip=pinned_ip,
        port=port,
        scheme="https",
    )


def mask_webhook_url(url: str) -> str:
    """Return a redacted ``scheme://host/***`` form that hides path tokens and queries."""
    if not isinstance(url, str):
        return _MASKED_FALLBACK_URL
    cleaned = url.strip()
    if not cleaned or _has_control_chars(cleaned):
        return _MASKED_FALLBACK_URL

    try:
        parsed = urlsplit(cleaned)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return _MASKED_FALLBACK_URL

    scheme = parsed.scheme.lower()
    if not scheme or not hostname or "%" in hostname:
        return _MASKED_FALLBACK_URL

    host_display = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80 if scheme == "http" else None
    if port is not None and port != default_port:
        host_display = f"{host_display}:{port}"
    return f"{scheme}://{host_display}/***"


def sign_webhook_payload(payload_bytes: bytes, signing_secret: str) -> str:
    """Compute an ``sha256=<hex>`` HMAC-SHA256 signature over ``payload_bytes``."""
    if not isinstance(payload_bytes, (bytes, bytearray, memoryview)):
        raise TypeError("payload_bytes must be a bytes-like object.")
    if not isinstance(signing_secret, str) or not signing_secret:
        raise ValueError("signing_secret must be a non-empty string.")
    digest = hmac.new(
        signing_secret.encode("utf-8"),
        payload_bytes,
        hashlib.sha256,
    ).hexdigest()
    return f"sha256={digest}"


async def deliver_webhook(
    url: str,
    payload: Mapping[str, Any],
    *,
    allow_private_webhooks: bool = False,
    signing_secret: str | None = None,
    timeout_sec: float = 5.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> WebhookDeliveryResult:
    """Validate, pin, optionally sign, and POST a JSON payload to a webhook endpoint."""
    if (
        isinstance(timeout_sec, bool)
        or not isinstance(timeout_sec, (int, float))
        or not math.isfinite(timeout_sec)
        or timeout_sec <= 0
    ):
        raise ValueError("timeout_sec must be a finite positive number.")

    target = await validate_and_pin_url(
        url,
        allow_private_webhooks=allow_private_webhooks,
    )
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")

    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Host": target.host_header,
        "User-Agent": _USER_AGENT,
    }
    if signing_secret:
        headers[_SIGNATURE_HEADER] = sign_webhook_payload(body, signing_secret)

    effective_transport = (
        transport if transport is not None else httpx.AsyncHTTPTransport(trust_env=False)
    )
    masked_url = mask_webhook_url(target.original_url)

    try:
        async with httpx.AsyncClient(
            transport=effective_transport,
            trust_env=False,
            follow_redirects=False,
            timeout=timeout_sec,
        ) as client:
            response = await client.post(
                target.pinned_url,
                content=body,
                headers=headers,
                extensions={"sni_hostname": target.original_host},
            )
    except httpx.TimeoutException:
        raise WebhookDeliveryError(f"Webhook delivery timed out for {masked_url}.") from None
    except httpx.RequestError as exc:
        raise WebhookDeliveryError(
            f"Webhook delivery failed ({type(exc).__name__}) for {masked_url}."
        ) from None

    if 300 <= response.status_code < 400:
        raise WebhookBlockedError("Webhook redirects are blocked.")

    return WebhookDeliveryResult(
        status_code=response.status_code,
        ok=(200 <= response.status_code < 300),
        pinned_ip=target.pinned_ip,
    )
