import asyncio
from collections.abc import Awaitable, Callable
import ipaddress
import socket
from typing import Any
from urllib.parse import urlparse

import httpx

_BLOCKED_INTERNAL_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "0.0.0.0",
        "redis",
        "qdrant",
        "llama-server",
        "guard-proxy",
        "target-api",
        "blue-core",
        "blue-core-api",
        "soc-dashboard",
        "red-agent",
        "caddy",
        "host.docker.internal",
        "metadata.google.internal",
        "metadata",
    }
)


_IPV4_MAPPED_V6_NET = ipaddress.IPv6Network("::ffff:0:0/96")
_CGNAT_V4_NET = ipaddress.IPv4Network("100.64.0.0/10")
_NAT64_V6_NET = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_V6_NET = ipaddress.IPv6Network("64:ff9b:1::/48")


def _parse_allow_cidrs(
    cidrs: list[str] | None,
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in cidrs or []:
        text = (raw or "").strip()
        if not text:
            continue
        try:
            net = ipaddress.ip_network(text, strict=False)
            if isinstance(net, ipaddress.IPv6Network) and net.subnet_of(_IPV4_MAPPED_V6_NET):
                v4_addr = net.network_address.ipv4_mapped
                if v4_addr is not None:
                    net = ipaddress.IPv4Network(f"{v4_addr}/{net.prefixlen - 96}", strict=False)
            nets.append(net)
        except ValueError:
            continue
    return nets


def _unwrap_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _is_disallowed_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    allowed_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    unwrapped = _unwrap_ip(addr)
    if any(unwrapped.version == net.version and unwrapped in net for net in allowed_nets):
        return False
    if isinstance(addr, ipaddress.IPv6Address):
        if addr in _NAT64_V6_NET or addr in _NAT64_LOCAL_V6_NET:
            return True
        if addr.sixtofour is not None and _is_disallowed_ip(addr.sixtofour, allowed_nets):
            return True
        if addr.teredo is not None and (
            _is_disallowed_ip(addr.teredo[0], allowed_nets)
            or _is_disallowed_ip(addr.teredo[1], allowed_nets)
        ):
            return True
    is_cgnat = isinstance(unwrapped, ipaddress.IPv4Address) and unwrapped in _CGNAT_V4_NET
    return bool(
        unwrapped.is_loopback
        or unwrapped.is_private
        or unwrapped.is_link_local
        or unwrapped.is_multicast
        or unwrapped.is_reserved
        or unwrapped.is_unspecified
        or is_cgnat
    )


def validate_webhook_url(
    url: str,
    *,
    allow_private_cidrs: list[str] | None = None,
    resolve_dns: bool = True,
) -> str:
    """Validate an outbound webhook URL against SSRF to loopback/private/link-local/internal hosts.

    Returns the stripped URL if safe, or raises ValueError with a clear reason.
    """
    cleaned = (url or "").strip()
    if not cleaned:
        raise ValueError("Webhook URL cannot be empty")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Webhook URL must use http:// or https://")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Webhook URL must not contain embedded credentials")
    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Webhook URL has an invalid port: {exc}") from exc
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Webhook URL must include a valid hostname")

    allowed_nets = _parse_allow_cidrs(allow_private_cidrs)

    # 1. Literal IP check (IPv4, IPv6, IPv4-mapped IPv6, and legacy short/decimal/hex/octal IPv4)
    try:
        ip_literal: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(host)
    except ValueError:
        ip_literal = None
        try:
            packed = socket.inet_aton(host)
            ip_literal = ipaddress.IPv4Address(packed)
        except OSError:
            ip_literal = None

    if ip_literal is not None:
        if _is_disallowed_ip(ip_literal, allowed_nets):
            raise ValueError(
                f"Webhook target IP '{host}' is blocked (loopback/private/link-local/reserved)"
            )
        return cleaned

    # 2. Internal Docker / localhost / cloud-metadata hostname check
    if host in _BLOCKED_INTERNAL_HOSTS or host.endswith((".localhost", ".internal")):
        raise ValueError(f"Webhook target host '{host}' is a blocked internal hostname")

    # 3. Optional DNS resolution check (blocks domains resolving to internal/private IPs)
    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, parsed_port or (443 if parsed.scheme == "https" else 80))
            for _fam, _type, _proto, _canon, sockaddr in infos:
                ip_str = sockaddr[0]
                try:
                    resolved_ip = ipaddress.ip_address(ip_str)
                except ValueError:
                    continue
                if _is_disallowed_ip(resolved_ip, allowed_nets):
                    raise ValueError(
                        f"Webhook host '{host}' resolves to blocked IP '{resolved_ip}'"
                    )
        except socket.gaierror:
            # Unresolvable hostnames (e.g. air-gapped or MockTransport unit tests) are
            # permitted here and will fail open cleanly on real HTTP delivery if unreachable.
            pass

    return cleaned


class WebhookSSRFError(httpx.ConnectError, ValueError):
    """Raised when a webhook target resolves to or specifies a blocked/internal IP."""


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        try:
            packed = socket.inet_aton(host)
            return ipaddress.IPv4Address(packed)
        except OSError:
            return None


async def resolve_and_validate_webhook_ips(
    host: str,
    port: int,
    *,
    allow_private_cidrs: list[str] | None = None,
    dns_timeout: float = 2.0,
    resolver: Callable[[str, int], Awaitable[list[Any]]] | None = None,
) -> list[str]:
    """Resolve webhook host via async DNS and reject if ANY returned IP is disallowed."""
    cleaned_host = (host or "").strip().lower().rstrip(".")
    if not cleaned_host:
        raise WebhookSSRFError("Webhook URL must include a valid hostname")

    allowed_nets = _parse_allow_cidrs(allow_private_cidrs)

    ip_literal = _parse_ip_literal(cleaned_host)
    if ip_literal is not None:
        if _is_disallowed_ip(ip_literal, allowed_nets):
            raise WebhookSSRFError(
                f"Webhook target IP '{cleaned_host}' is blocked (loopback/private/link-local/reserved)"
            )
        return [str(_unwrap_ip(ip_literal))]

    if cleaned_host in _BLOCKED_INTERNAL_HOSTS or cleaned_host.endswith((".localhost", ".internal")):
        raise WebhookSSRFError(
            f"Webhook target host '{cleaned_host}' is a blocked internal hostname"
        )

    try:
        if resolver is not None:
            infos = await asyncio.wait_for(resolver(cleaned_host, port), timeout=dns_timeout)
        else:
            loop = asyncio.get_running_loop()
            infos = await asyncio.wait_for(
                loop.getaddrinfo(cleaned_host, port, type=socket.SOCK_STREAM),
                timeout=dns_timeout,
            )
    except asyncio.TimeoutError as exc:
        raise httpx.ConnectTimeout(
            f"DNS resolution timed out for webhook host '{cleaned_host}'"
        ) from exc
    except socket.gaierror as exc:
        raise httpx.ConnectError(
            f"DNS resolution failed for webhook host '{cleaned_host}': {exc}"
        ) from exc

    validated_ips: list[str] = []
    seen: set[str] = set()
    for entry in infos or []:
        if isinstance(entry, (tuple, list)) and len(entry) >= 5:
            ip_str = str(entry[4][0])
        else:
            ip_str = str(entry)
        try:
            resolved_ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if _is_disallowed_ip(resolved_ip, allowed_nets):
            raise WebhookSSRFError(
                f"Webhook host '{cleaned_host}' resolves to blocked IP '{resolved_ip}'"
            )
        canonical = str(_unwrap_ip(resolved_ip))
        if canonical not in seen:
            seen.add(canonical)
            validated_ips.append(canonical)

    if not validated_ips:
        raise httpx.ConnectError(f"No IP addresses resolved for webhook host '{cleaned_host}'")

    return validated_ips


class PinnedWebhookTransport(httpx.AsyncBaseTransport):
    """DNS-rebinding-resistant async transport that pins each request to validated IPs."""

    def __init__(
        self,
        *,
        allow_private_cidrs: list[str] | None = None,
        dns_timeout: float = 2.0,
        resolver: Callable[[str, int], Awaitable[list[Any]]] | None = None,
        inner_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._allow_private_cidrs = list(allow_private_cidrs or [])
        self._dns_timeout = dns_timeout
        self._resolver = resolver
        self._owns_inner = inner_transport is None
        self._inner = inner_transport or httpx.AsyncHTTPTransport(
            limits=httpx.Limits(max_keepalive_connections=0)
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme not in ("http", "https"):
            raise WebhookSSRFError("Webhook URL must use http:// or https://")

        host = (request.url.host or "").strip().lower().rstrip(".")
        port = request.url.port or (443 if request.url.scheme == "https" else 80)

        ips = await resolve_and_validate_webhook_ips(
            host,
            port,
            allow_private_cidrs=self._allow_private_cidrs,
            dns_timeout=self._dns_timeout,
            resolver=self._resolver,
        )

        body = await request.aread()
        raw_host_ascii = request.url.raw_host.decode("ascii")
        sni_host = raw_host_ascii.rstrip(".")
        orig_host = request.headers.get("host")
        if not orig_host:
            host_part = f"[{raw_host_ascii}]" if ":" in raw_host_ascii else raw_host_ascii
            orig_host = f"{host_part}:{request.url.port}" if request.url.port is not None else host_part

        is_ip_literal = _parse_ip_literal(host) is not None
        last_exc: Exception | None = None

        for ip in ips:
            pinned_url = request.url.copy_with(host=ip)
            headers = request.headers.copy()
            headers["host"] = orig_host
            extensions = dict(request.extensions)
            if request.url.scheme == "https" and not is_ip_literal and sni_host:
                extensions["sni_hostname"] = sni_host

            pinned_request = httpx.Request(
                method=request.method,
                url=pinned_url,
                headers=headers,
                content=body,
                extensions=extensions,
            )
            try:
                return await self._inner.handle_async_request(pinned_request)
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                last_exc = exc
                continue

        assert last_exc is not None
        raise last_exc

    async def aclose(self) -> None:
        if self._owns_inner:
            await self._inner.aclose()


def build_webhook_client(
    *,
    timeout: float | httpx.Timeout,
    allow_private_cidrs: list[str] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> httpx.AsyncClient:
    """Construct a hardened outbound webhook AsyncClient with IP-pinning & no redirects/env proxies."""
    effective_transport = (
        transport
        if transport is not None
        else PinnedWebhookTransport(allow_private_cidrs=allow_private_cidrs)
    )
    return httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        transport=effective_transport,
    )
