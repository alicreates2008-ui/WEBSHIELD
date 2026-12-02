"""SSRF-safe fetch used by the HTTP headers scanner.

The headers scanner never opens its own socket. It calls safe_get().
This module allows only public addresses, ports 80 and 443, and the
hostname that was requested (plus its www / non-www twin). Redirects
to anywhere else are refused. Certificate verification stays on.
"""
import asyncio
import ssl
from urllib.parse import urljoin, urlsplit

from config import settings
from .ssl_checker import resolve_public_ip


class UnsafeTarget(Exception):
    """The address is not allowed for this scan."""


class TooManyRedirects(Exception):
    """The site redirected more times than the configured limit."""


class UnreadableResponse(Exception):
    """The reply was not a readable HTTP response."""


class SafeResponse:
    """Small response object the headers scanner already knows how to read."""

    def __init__(self, status_code: int, headers: dict, url: str):
        self.status_code = status_code
        self.headers = headers
        self.url = url


def _allowed_names(hosts) -> set[str]:
    names = set()
    for host in hosts or ():
        name = str(host).lower().rstrip(".")
        if not name:
            continue
        names.add(name)
        if name.startswith("www."):
            names.add(name[4:])
        else:
            names.add("www." + name)
    return names


def _split_target(url: str, allowed: set[str]) -> tuple[str, str, int, str, str]:
    if not url or any(ch in url for ch in "\r\n\t "):
        raise UnsafeTarget("The address is not valid.")
    parts = urlsplit(url)
    if parts.username or parts.password:
        raise UnsafeTarget("The address is not valid.")
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise UnsafeTarget("Only web addresses can be scanned.")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host or host not in allowed:
        raise UnsafeTarget("The address is not part of this scan.")
    port = parts.port or (443 if scheme == "https" else 80)
    if port not in settings.allowed_ports:
        raise UnsafeTarget("That network port is not allowed.")
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    if not path.isascii():
        raise UnsafeTarget("The address is not valid.")
    shown_port = "" if port in (80, 443) else f":{port}"
    final = f"{scheme}://{host}{shown_port}{path}"
    return scheme, host, port, path, final


def _split_headers(raw: bytes) -> tuple[int, dict]:
    end = raw.find(b"\r\n\r\n")
    if end == -1:
        end = raw.find(b"\n\n")
    if end == -1:
        raise UnreadableResponse("No header block.")
    text = raw[:end].decode("iso-8859-1", errors="replace")
    lines = text.splitlines()
    if not lines or " " not in lines[0]:
        raise UnreadableResponse("Missing status line.")
    bits = lines[0].split(" ", 2)
    if len(bits) < 2 or not bits[1].isdigit():
        raise UnreadableResponse("Missing status code.")
    folded: dict[str, tuple[str, str]] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        key = name.strip().lower()
        if not key:
            continue
        val = value.strip()
        if key in folded:
            original, previous = folded[key]
            folded[key] = (original, previous + ", " + val)
        else:
            folded[key] = (name.strip(), val)
    headers = {original: val for original, val in folded.values()}
    return int(bits[1]), headers


async def _read_header_bytes(reader: asyncio.StreamReader) -> bytes:
    data = b""
    limit = settings.max_response_bytes
    while b"\r\n\r\n" not in data and b"\n\n" not in data:
        chunk = await reader.read(1024)
        if not chunk:
            break
        data += chunk
        if len(data) > limit:
            raise UnreadableResponse("Header block too large.")
    return data


async def _one_request(url: str, allowed: set[str]) -> SafeResponse:
    scheme, host, port, path, final = _split_target(url, allowed)
    ip = await asyncio.to_thread(resolve_public_ip, host, port)
    connect_kwargs = {}
    if scheme == "https":
        connect_kwargs["ssl"] = ssl.create_default_context()
        connect_kwargs["server_hostname"] = host
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, **connect_kwargs),
            timeout=settings.request_timeout,
        )
        host_header = host if port in (80, 443) else f"{host}:{port}"
        payload = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"User-Agent: {settings.user_agent}\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        )
        writer.write(payload.encode("ascii"))
        await writer.drain()
        raw = await asyncio.wait_for(
            _read_header_bytes(reader),
            timeout=settings.request_timeout,
        )
        status, headers = _split_headers(raw)
        return SafeResponse(status, headers, final)
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


def _location(headers: dict) -> str | None:
    for name, value in headers.items():
        if name.lower() == "location":
            return value
    return None


async def safe_get(url: str, allowed_hosts) -> SafeResponse:
    """GET one public URL and follow redirects that stay on the allowed host.

    Returns a response with status_code, headers, and url (the final address).
    Raises UnsafeTarget, TooManyRedirects, UnreadableResponse, InvalidDomain,
    or a normal network/timeout/TLS error. Callers must not show those
    exception strings to users.
    """
    allowed = _allowed_names(allowed_hosts)
    if not allowed:
        raise UnsafeTarget("No website was approved for this scan.")
    current = url
    seen = set()
    for _ in range(settings.max_redirects + 1):
        if current in seen:
            raise TooManyRedirects("Repeated redirect.")
        seen.add(current)
        response = await _one_request(current, allowed)
        if response.status_code not in (301, 302, 303, 307, 308):
            return response
        location = _location(response.headers)
        if not location:
            return response
        nxt = urljoin(response.url, location.strip())
        # Reject the next hop before connecting if it leaves the allowed site.
        _split_target(nxt, allowed)
        current = nxt
    raise TooManyRedirects("Redirect limit reached.")
