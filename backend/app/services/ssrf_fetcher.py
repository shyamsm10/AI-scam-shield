"""SSRF-hardened URL validator and bounded web page inspector."""

import asyncio
import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from app.core.config import Settings

ALLOWED_PORTS: frozenset[int] = frozenset({80, 443, 8080, 8443})
ALLOWED_CONTENT_TYPES: frozenset[str] = frozenset(
    {"text/html", "text/plain", "application/xhtml+xml"}
)
BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }
)
# Additional non-public IPv4 networks (CGNAT RFC 6598, benchmarking, multicast/reserved)
_EXTRA_BLOCKED_NETS = (
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("fd00:ec2::/32"),
)


class SSRFBlockedError(ValueError):
    """Raised when a URL violates SSRF safety rules."""


@dataclass(frozen=True)
class FetchedPageData:
    """Sanitized metadata and extracted DOM signals from a fetched URL."""

    final_url: str
    status_code: int
    content_type: str
    redirect_chain: list[str] = field(default_factory=list)
    title: str = ""
    text_excerpt: str = ""
    links: list[dict[str, str]] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)
    meta_refresh_targets: list[str] = field(default_factory=list)
    inline_script_signals: list[str] = field(default_factory=list)
    fetch_error: str | None = None


def is_public_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable public IP address."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False

    # Python's is_global covers public vs shared/documentation/benchmarking in modern versions,
    # and we additionally enforce explicit network blocks for defense-in-depth.
    if not addr.is_global:
        return False

    for net in _EXTRA_BLOCKED_NETS:
        if addr in net:
            return False

    return True


async def resolve_and_validate_url(url: str) -> tuple[str, str, int]:
    """Validate URL syntax, port, hostname, and DNS resolution against SSRF.

    Returns (normalized_url, pinned_ip, port).
    """
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SSRFBlockedError("Only http and https URLs are allowed.")

    if parsed.username or parsed.password:
        raise SSRFBlockedError("URLs containing embedded credentials are blocked.")

    hostname = parsed.hostname
    if not hostname:
        raise SSRFBlockedError("URL is missing a valid hostname.")

    normalized_host = hostname.rstrip(".").lower()
    if (
        normalized_host in BLOCKED_HOSTNAMES
        or normalized_host.endswith(".local")
        or normalized_host.endswith(".internal")
        or normalized_host.endswith(".localhost")
    ):
        raise SSRFBlockedError(f"Blocked internal hostname: {normalized_host}")

    port = parsed.port or (443 if scheme == "https" else 80)
    if port not in ALLOWED_PORTS:
        raise SSRFBlockedError(f"Port {port} is not permitted for URL inspection.")

    # Convert IDN hostnames to ASCII punycode before resolution
    try:
        ascii_host = normalized_host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise SSRFBlockedError("Invalid internationalized domain name.") from exc

    # Direct IP literal check
    try:
        ipaddress.ip_address(ascii_host)
        if not is_public_ip(ascii_host):
            raise SSRFBlockedError(f"Blocked non-public IP address: {ascii_host}")
        return parsed.geturl(), ascii_host, port
    except ValueError:
        pass

    # Resolve DNS and verify EVERY returned A/AAAA record is a public IP
    loop = asyncio.get_running_loop()
    try:
        addr_infos = await loop.getaddrinfo(
            ascii_host,
            port,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"DNS resolution failed for host: {ascii_host}") from exc

    resolved_ips: list[str] = []
    for info in addr_infos:
        sockaddr = info[4]
        ip_candidate = str(sockaddr[0])
        if not is_public_ip(ip_candidate):
            raise SSRFBlockedError(
                f"Host {ascii_host} resolved to blocked non-public IP {ip_candidate}."
            )
        if ip_candidate not in resolved_ips:
            resolved_ips.append(ip_candidate)

    if not resolved_ips:
        raise SSRFBlockedError(f"No valid public IP addresses resolved for {ascii_host}.")

    return parsed.geturl(), resolved_ips[0], port


def extract_html_signals(html_text: str, base_url: str) -> dict[str, Any]:
    """Safely parse HTML using BeautifulSoup to extract phishing/scam indicators."""
    soup = BeautifulSoup(html_text, "html.parser")

    title = ""
    if soup.title and soup.title.string:
        title = " ".join(soup.title.string.split())[:200]

    # Extract meta-refresh redirects
    meta_refresh_targets: list[str] = []
    for meta in soup.find_all("meta", attrs={"http-equiv": True}):
        http_equiv = str(meta.get("http-equiv", "")).lower()
        if http_equiv == "refresh":
            content = str(meta.get("content", ""))
            meta_refresh_targets.append(content[:300])

    # Extract anchor text vs href pairs (detects deceptive link masking)
    links: list[dict[str, str]] = []
    for anchor in soup.find_all("a", href=True)[:50]:
        href_raw = str(anchor.get("href", "")).strip()
        if not href_raw or href_raw.startswith("#"):
            continue
        resolved_href = urljoin(base_url, href_raw)
        anchor_text = " ".join(anchor.get_text(" ", strip=True).split())[:200]
        links.append({"text": anchor_text, "href": resolved_href[:500]})

    # Extract form actions and password/sensitive field counts
    forms: list[dict[str, Any]] = []
    for form in soup.find_all("form")[:15]:
        action_raw = str(form.get("action", "")).strip()
        resolved_action = urljoin(base_url, action_raw) if action_raw else base_url
        method = str(form.get("method", "get")).upper()
        inputs = form.find_all("input")
        input_types = [str(inp.get("type", "text")).lower() for inp in inputs]
        input_names = [str(inp.get("name", "")).lower() for inp in inputs]
        forms.append(
            {
                "action": resolved_action[:500],
                "method": method[:10],
                "has_password": "password" in input_types,
                "field_names": [n for n in input_names if n][:15],
            }
        )

    # Detect obfuscated inline JS indicators without executing anything
    script_signals: list[str] = []
    for script in soup.find_all("script")[:20]:
        body = script.string or ""
        lower_body = body.lower()
        if any(sig in lower_body for sig in ("atob(", "fromcharcode", "eval(", "unescape(")):
            script_signals.append("obfuscated_inline_script")
            break

    # Remove script/style/noscript tags for clean text excerpt
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    visible_text = " ".join(soup.get_text(" ", strip=True).split())[:4000]

    return {
        "title": title,
        "text_excerpt": visible_text,
        "links": links,
        "forms": forms,
        "meta_refresh_targets": meta_refresh_targets,
        "inline_script_signals": script_signals,
    }


async def fetch_url_safely(
    url: str,
    settings: Settings,
    transport: httpx.AsyncBaseTransport | None = None,
) -> FetchedPageData:
    """Fetch a user-submitted URL with strict SSRF, DNS-pinning, redirect, and size bounds."""
    current_url = url.strip()
    redirect_chain: list[str] = []

    timeout = httpx.Timeout(
        connect=min(4.0, settings.url_fetch_timeout_seconds),
        read=settings.url_fetch_timeout_seconds,
        write=4.0,
        pool=4.0,
    )

    client_kwargs: dict[str, Any] = {
        "timeout": timeout,
        "follow_redirects": False,
        "max_redirects": 0,
        "headers": {
            "User-Agent": "ScamShield-Inspector/1.0 (+https://scamshield.local/security)",
            "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9",
        },
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        for hop in range(settings.url_fetch_max_redirects + 1):
            validated_url, pinned_ip, port = await resolve_and_validate_url(current_url)
            parsed = urlparse(validated_url)
            original_host = parsed.hostname or ""

            # Pin TCP connection to the validated IP to defeat DNS rebinding (TTL=0 attacks)
            if transport is None:
                ip_formatted = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
                pinned_netloc = f"{ip_formatted}:{port}"
                pinned_url = parsed._replace(netloc=pinned_netloc).geturl()
                req_headers = {"Host": parsed.netloc}
                extensions = (
                    {"sni_hostname": original_host} if parsed.scheme.lower() == "https" else {}
                )
            else:
                pinned_url = validated_url
                req_headers = {}
                extensions = {}

            try:
                async with client.stream(
                    "GET",
                    pinned_url,
                    headers=req_headers,
                    extensions=extensions,
                ) as response:
                    if response.status_code in {301, 302, 303, 307, 308}:
                        location = response.headers.get("location")
                        if not location:
                            return FetchedPageData(
                                final_url=validated_url,
                                status_code=response.status_code,
                                content_type="",
                                redirect_chain=redirect_chain,
                                fetch_error="Redirect response missing Location header.",
                            )
                        if hop >= settings.url_fetch_max_redirects:
                            return FetchedPageData(
                                final_url=validated_url,
                                status_code=response.status_code,
                                content_type="",
                                redirect_chain=redirect_chain,
                                fetch_error="Exceeded maximum allowed redirect hops.",
                            )
                        next_url = urljoin(validated_url, location)
                        redirect_chain.append(next_url)
                        current_url = next_url
                        continue

                    raw_ct = response.headers.get("content-type", "text/plain")
                    mime_type = raw_ct.split(";")[0].strip().lower()
                    if mime_type and mime_type not in ALLOWED_CONTENT_TYPES:
                        return FetchedPageData(
                            final_url=validated_url,
                            status_code=response.status_code,
                            content_type=mime_type,
                            redirect_chain=redirect_chain,
                            fetch_error=f"Unsupported content-type '{mime_type}' skipped.",
                        )

                    chunks: list[bytes] = []
                    total_bytes = 0
                    async for chunk in response.aiter_bytes(chunk_size=8192):
                        total_bytes += len(chunk)
                        if total_bytes > settings.url_fetch_max_bytes:
                            chunks.append(
                                chunk[: settings.url_fetch_max_bytes - (total_bytes - len(chunk))]
                            )
                            break
                        chunks.append(chunk)

                    body_bytes = b"".join(chunks)
                    decoded = body_bytes.decode("utf-8", errors="replace")

                    if (
                        mime_type in {"text/html", "application/xhtml+xml"}
                        or "<html" in decoded[:500].lower()
                    ):
                        signals = extract_html_signals(decoded, validated_url)
                    else:
                        signals = {
                            "title": "",
                            "text_excerpt": " ".join(decoded.split())[:4000],
                            "links": [],
                            "forms": [],
                            "meta_refresh_targets": [],
                            "inline_script_signals": [],
                        }

                    return FetchedPageData(
                        final_url=validated_url,
                        status_code=response.status_code,
                        content_type=mime_type or "text/plain",
                        redirect_chain=redirect_chain,
                        title=signals["title"],
                        text_excerpt=signals["text_excerpt"],
                        links=signals["links"],
                        forms=signals["forms"],
                        meta_refresh_targets=signals["meta_refresh_targets"],
                        inline_script_signals=signals["inline_script_signals"],
                    )
            except SSRFBlockedError:
                raise
            except httpx.HTTPError as exc:
                return FetchedPageData(
                    final_url=validated_url,
                    status_code=0,
                    content_type="",
                    redirect_chain=redirect_chain,
                    fetch_error=f"Network error while inspecting target: {type(exc).__name__}",
                )

    return FetchedPageData(
        final_url=current_url,
        status_code=0,
        content_type="",
        redirect_chain=redirect_chain,
        fetch_error="Exceeded redirect limit.",
    )
