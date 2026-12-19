"""Shared URL/host safety checks (SSRF guard), used by URLReachability, AgentGuard and the
phone alerts (Web Push).

DNS rebinding: a name can resolve to a public IP when it is checked and to 127.0.0.1 (or
another internal IP) a moment later when the connection is made. So every outbound
connection Orto makes goes through `resolve_public` ONCE, every IP of that one answer is
checked, and the socket is then opened to one of exactly those checked IPs (`pin_connection`).
The name is never looked up a second time. The Host header, TLS SNI and the certificate
check still use the original name. Anything unclear is refused (fail closed).
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from urllib.parse import urlsplit

from urllib3.exceptions import LocationParseError
from urllib3.util import parse_url

INTERNAL_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
MAX_READ = 64 * 1024


class UnsafeAddress(ValueError):
    """A host or URL that Orto refuses to connect to (internal, unresolvable or malformed)."""


def is_printable_ascii(text: str, allow_space: bool = True) -> bool:
    low = 0x20 if allow_space else 0x21
    return all(low <= ord(c) <= 0x7E for c in text)


def is_internal_hostname(host: str) -> bool:
    """localhost and the reserved local-network name suffixes (host must be lowercase)."""
    return host == "localhost" or host.endswith(INTERNAL_HOST_SUFFIXES)


# IPv6: only global unicast (2000::/3) that ipaddress calls global, minus these ranges.
# Everything else (::a.b.c.d, ::ffff:0:a.b.c.d, fec0::/10, fc00::/7, 64:ff9b:1::/48, ...)
# is refused. Mapped (::ffff:a.b.c.d) and NAT64 (64:ff9b::/96) are judged by the IPv4 inside.
_V6_GLOBAL_UNICAST = ipaddress.ip_network("2000::/3")
_V6_REFUSED = tuple(
    ipaddress.ip_network(n)
    for n in (
        "2001::/23",  # IETF protocol assignments: Teredo, ORCHIDv2 (2001:20::/28), ...
        "2001:db8::/32",  # documentation
        "2002::/16",  # 6to4 (an IPv4 address inside)
        "3fff::/20",  # documentation
    )
)
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def is_public_ip(value: str) -> bool:
    """True only for a plain public unicast IP. Scoped addresses are refused; an IPv4
    address carried inside IPv6 is refused, or judged by the IPv4 inside (mapped, NAT64)."""
    if type(value) is not str or "%" in value:
        return False
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return is_public_ip(str(ip.ipv4_mapped))
        if ip in _NAT64:
            return is_public_ip(str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)))
        if ip not in _V6_GLOBAL_UNICAST or any(ip in n for n in _V6_REFUSED):
            return False
        if ip.sixtofour is not None or ip.teredo is not None:
            return False
    return bool(ip.is_global) and not ip.is_multicast


def resolve_public(host: str, port: int) -> tuple[str, ...]:
    """Look the name up ONCE; return its IPs only if every one of them is public.

    Raises UnsafeAddress when the lookup fails, gives nothing, or gives any internal IP.
    Connect with `pin_connection` to one of the returned IPs; never look the name up again.
    """
    if type(host) is not str or not host or not 0 < port < 65536:
        raise UnsafeAddress("invalid host or port")
    host = host.strip("[]").lower()
    if is_internal_hostname(host):
        raise UnsafeAddress("internal host name")
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError, ValueError) as exc:
        raise UnsafeAddress("host does not resolve") from exc
    ips: list[str] = []
    for info in infos or ():
        try:
            ip = info[4][0]
        except (IndexError, TypeError) as exc:
            raise UnsafeAddress("odd resolver answer") from exc
        if not is_public_ip(ip):
            raise UnsafeAddress("host resolves to an internal address")
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise UnsafeAddress("host does not resolve")
    return tuple(ips)


@dataclass(frozen=True)
class PublicTarget:
    """A URL that passed the SSRF guard, with the IPs it was checked against."""

    scheme: str
    host: str  # lowercase, no brackets: Host header, SNI and certificate name
    port: int
    target: str  # path + query to send (never empty)
    ips: tuple[str, ...]


def check_public_url(url: str) -> PublicTarget:
    """SSRF guard: a plain http(s) URL whose host resolves (once) to public IPs only.

    Fails closed (raises UnsafeAddress): backslashes, whitespace/control/non-ASCII
    characters, user@host, invalid ports, and URLs where urllib.parse and urllib3 disagree
    on host or port are all refused.
    """
    if type(url) is not str or not url or "\\" in url:
        raise UnsafeAddress("malformed URL")
    if not is_printable_ascii(url, allow_space=False):
        raise UnsafeAddress("malformed URL")
    try:
        parsed = urlsplit(url)
        std_host, std_port = parsed.hostname, parsed.port
        u3 = parse_url(url)
    except (ValueError, LocationParseError) as exc:
        raise UnsafeAddress("malformed URL") from exc
    if parsed.scheme not in ("http", "https") or u3.scheme not in ("http", "https"):
        raise UnsafeAddress("not http(s)")
    if "@" in parsed.netloc or u3.auth is not None or not std_host or not u3.host:
        raise UnsafeAddress("malformed URL")
    u3_host = u3.host.strip("[]").lower()
    if u3_host != std_host.lower() or u3.port != std_port:
        raise UnsafeAddress("ambiguous URL")
    port = std_port or (443 if parsed.scheme == "https" else 80)
    ips = resolve_public(u3_host, port)
    target = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    return PublicTarget(parsed.scheme, u3_host, port, target, ips)


def is_safe_public_url(url: str) -> bool:
    """True only for a plain http(s) URL whose host resolves to public IPs only.

    A True here says nothing about a later lookup: to connect, use `safe_request` (or
    `check_public_url` + `pin_connection`), which connects to the checked IPs only.
    """
    try:
        check_public_url(url)
    except UnsafeAddress:
        return False
    return True


def pin_connection(conn: http.client.HTTPConnection, ips: tuple[str, ...]) -> None:
    """Make an http.client connection open its socket to one of `ips` (already checked by
    `resolve_public`) instead of looking `conn.host` up again. Host header, SNI and the
    certificate check keep using conn.host."""
    checked = tuple(ip for ip in ips if is_public_ip(ip))
    if not checked or len(checked) != len(ips):
        raise UnsafeAddress("no checked public address to connect to")
    expected_host = conn.host

    def create_connection(address, timeout=None, source_address=None, *args, **kwargs):
        host, port = address[0], address[1]
        if host != expected_host:  # e.g. a proxy tunnel: not allowed here
            raise OSError("refused: unexpected connection target")
        last: OSError | None = None
        for ip in checked:
            try:
                return socket.create_connection((ip, port), timeout, source_address)
            except OSError as exc:  # noqa: PERF203 (try the next checked IP)
                last = exc
        raise last or OSError("could not connect")

    conn._create_connection = create_connection  # type: ignore[attr-defined]


@contextmanager
def total_deadline(conn: http.client.HTTPConnection, seconds: float) -> Iterator[None]:
    """Limit a whole request (connect, send, every read) to `seconds`, not only each socket
    operation: a server that drips one byte at a time is cut off. At the deadline the socket
    is shut down and TimeoutError (an OSError) is raised."""
    expired = threading.Event()

    def fire() -> None:
        expired.set()
        sock = getattr(conn, "sock", None)
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except (OSError, AttributeError):
                pass

    timer = threading.Timer(seconds, fire)
    timer.daemon = True
    timer.start()
    try:
        yield
    except Exception:
        if expired.is_set():
            raise TimeoutError("the whole request took too long") from None
        raise
    finally:
        timer.cancel()
    if expired.is_set():
        raise TimeoutError("the whole request took too long")


def open_pinned(
    target: PublicTarget, timeout: float, context: ssl.SSLContext | None = None
) -> http.client.HTTPConnection:
    """An http.client connection to `target` that can only reach its checked IPs."""
    if target.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            target.host, target.port, timeout=timeout,
            context=context or ssl.create_default_context(),
        )  # fmt: skip
    else:
        conn = http.client.HTTPConnection(target.host, target.port, timeout=timeout)
    pin_connection(conn, target.ips)
    return conn


def safe_request(
    method: str,
    url: str,
    timeout: float = 5.0,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str]]:
    """One http(s) request to a public URL, safe against DNS rebinding: the host is looked
    up once, every IP is checked, and the socket goes to a checked IP. Redirects are never
    followed (the caller gets the 3xx and must check the new URL again). No proxy is used
    (a proxy would look the name up itself). The whole request must finish within
    2 x timeout (`total_deadline`). Returns (status, lowercase headers).

    Raises UnsafeAddress for a refused URL, OSError/http.client.HTTPException otherwise.
    """
    target = check_public_url(url)
    conn = open_pinned(target, timeout)
    try:
        with total_deadline(conn, 2 * timeout):
            conn.request(method, target.target, body=body, headers=headers or {})
            resp = conn.getresponse()
            resp.read(MAX_READ)
            result = resp.status, {k.lower(): v for k, v in resp.getheaders()}
        return result
    finally:
        conn.close()
