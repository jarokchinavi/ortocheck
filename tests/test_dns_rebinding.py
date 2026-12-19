"""DNS rebinding: a name that answers with a public IP when it is checked and with an internal
IP (127.0.0.1, 10.x, 169.254.x, ::1, ...) when the connection is made must never reach the
internal IP. Orto looks the name up ONCE, checks every IP of that answer, and connects only to
a checked IP; Host header / TLS SNI keep the original name. Fake resolver, fake sockets: no
real network."""

from __future__ import annotations

import http.client
import io
import socket

import pytest

from orto import net_safety, webpush
from orto.net_safety import UnsafeAddress, check_public_url, is_safe_public_url, safe_request
from orto.output_scanners.url_reachability import URLReachability

PUBLIC = "93.184.216.34"  # made-up "public" test IP (documentation-style)
INTERNAL = ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "::ffff:127.0.0.1",
            "fe80::1", "100.64.0.1", "0.0.0.0", "fd00::1"]  # fmt: skip


def _info(ip, port):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    addr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
    return (family, socket.SOCK_STREAM, 6, "", addr)


class FlipResolver:
    """First lookup: the public IP. Every later lookup: the internal IP."""

    def __init__(self, internal, first=(PUBLIC,)):
        self.internal, self.first, self.calls = internal, first, []

    def __call__(self, host, port, *a, **k):
        self.calls.append(host)
        ips = self.first if len(self.calls) == 1 else (self.internal,)
        return [_info(ip, port) for ip in ips]


class FakeSocket:
    """Just enough of a socket for http.client: keeps what is sent, answers canned bytes."""

    def __init__(self, response: bytes):
        self.response, self.out = response, b""

    def setsockopt(self, *a):
        pass

    def sendall(self, data):
        self.out += bytes(data)

    def makefile(self, mode="rb", *a, **k):
        return io.BytesIO(self.response)

    def close(self):
        pass


class FakeNet:
    """Stands in for socket.create_connection: records where Orto connects and answers
    with a canned HTTP response (nothing leaves the process)."""

    def __init__(self, response=b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"):
        self.connected, self.response, self.socks = [], response, []

    def __call__(self, address, timeout=None, source_address=None, *a, **k):
        self.connected.append(address[0])
        sock = FakeSocket(self.response)
        self.socks.append(sock)
        return sock

    def sent(self, i=-1) -> bytes:
        return self.socks[i].out


@pytest.fixture
def net(monkeypatch):
    fake = FakeNet()
    monkeypatch.setattr(socket, "create_connection", fake)
    return fake


@pytest.mark.parametrize("internal", INTERNAL)
def test_flip_after_check_never_reaches_the_internal_ip(monkeypatch, net, internal):
    dns = FlipResolver(internal)
    monkeypatch.setattr(socket, "getaddrinfo", dns)
    status, _ = safe_request("GET", "http://flip.example/page?a=1", timeout=2)
    assert status == 200
    assert dns.calls == ["flip.example"]  # looked up exactly once
    assert net.connected == [PUBLIC]  # connected to the checked IP only
    req = net.sent()
    assert req.startswith(b"GET /page?a=1 HTTP/1.1\r\n")
    assert b"\r\nHost: flip.example\r\n" in req  # Host header keeps the name


@pytest.mark.parametrize("internal", INTERNAL)
def test_internal_answer_at_check_time_is_refused_without_connecting(monkeypatch, net, internal):
    monkeypatch.setattr(socket, "getaddrinfo", FlipResolver(internal, first=(internal,)))
    with pytest.raises(UnsafeAddress):
        safe_request("GET", "http://flip.example/")
    assert net.connected == []
    # one public + one internal IP in the same answer: refused too
    monkeypatch.setattr(socket, "getaddrinfo", FlipResolver(internal, first=(PUBLIC, internal)))
    assert not is_safe_public_url("http://flip.example/")
    assert URLReachability().is_reachable("http://flip.example/") is False
    assert net.connected == []


def test_resolver_failure_or_empty_answer_fails_closed(monkeypatch, net):
    def broken(*a, **k):
        raise socket.gaierror("made-up failure")

    monkeypatch.setattr(socket, "getaddrinfo", broken)
    with pytest.raises(UnsafeAddress):
        check_public_url("https://flip.example/")
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [])
    with pytest.raises(UnsafeAddress):
        check_public_url("https://flip.example/")
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [("odd",)])
    with pytest.raises(UnsafeAddress):
        check_public_url("https://flip.example/")
    assert net.connected == []


def test_https_keeps_sni_and_certificate_name(monkeypatch, net):
    monkeypatch.setattr(socket, "getaddrinfo", FlipResolver("127.0.0.1"))
    seen = {}

    class Ctx:  # records the TLS name; returns the plain fake socket
        post_handshake_auth = None

        def wrap_socket(self, sock, server_hostname=None, **k):
            seen["sni"] = server_hostname
            return sock

    target = check_public_url("https://flip.example/x")
    conn = net_safety.open_pinned(target, 2, context=Ctx())
    conn.request("GET", target.target)
    assert conn.getresponse().status == 200
    conn.close()
    assert seen["sni"] == "flip.example" and net.connected == [PUBLIC]
    # the real default context checks the certificate against the name
    real = http.client.HTTPSConnection("flip.example", 443, context=None)
    assert real._context.check_hostname and real._context.verify_mode.name == "CERT_REQUIRED"


def test_pinned_connection_refuses_any_other_target(monkeypatch, net):
    conn = http.client.HTTPConnection("flip.example", 80)
    net_safety.pin_connection(conn, (PUBLIC,))
    with pytest.raises(OSError):
        conn._create_connection(("other.example", 80), 2)
    with pytest.raises(UnsafeAddress):
        net_safety.pin_connection(http.client.HTTPConnection("x.example"), ("127.0.0.1",))
    with pytest.raises(UnsafeAddress):
        net_safety.pin_connection(http.client.HTTPConnection("x.example"), ())
    assert net.connected == []


def test_url_reachability_redirect_to_a_flipping_name(monkeypatch):
    fake = FakeNet(
        b"HTTP/1.1 302 Found\r\nLocation: http://second.example/\r\nContent-Length: 0\r\n\r\n"
    )
    monkeypatch.setattr(socket, "create_connection", fake)
    calls = []

    def dns(host, port, *a, **k):
        calls.append(host)
        ip = PUBLIC if host == "first.example" else "10.0.0.5"
        return [_info(ip, port)]

    monkeypatch.setattr(socket, "getaddrinfo", dns)
    assert URLReachability().is_reachable("http://first.example/") is False
    assert fake.connected == [PUBLIC] and calls == ["first.example", "second.example"]


def test_url_reachability_flip_connects_to_checked_ip(monkeypatch, net):
    dns = FlipResolver("169.254.169.254")
    monkeypatch.setattr(socket, "getaddrinfo", dns)
    assert URLReachability().is_reachable("http://flip.example/") is True
    assert net.connected == [PUBLIC] and dns.calls == ["flip.example"]


@pytest.mark.parametrize("internal", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"])
def test_web_push_flip_never_reaches_the_internal_ip(monkeypatch, internal):
    fake = FakeNet(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")
    monkeypatch.setattr(socket, "create_connection", fake)
    dns = FlipResolver(internal)
    monkeypatch.setattr(socket, "getaddrinfo", dns)
    seen = {}

    def wrap(self, sock, server_hostname=None, **k):
        seen["sni"] = server_hostname
        return sock

    monkeypatch.setattr(webpush.ssl.SSLContext, "wrap_socket", wrap)
    url = "https://web.push.apple.com/made-up"
    assert webpush.HttpPushSender().send(url, {"TTL": "60"}, b"x") == 201
    assert fake.connected == [PUBLIC] and dns.calls == ["web.push.apple.com"]
    assert seen["sni"] == "web.push.apple.com"
    assert b"\r\nHost: web.push.apple.com\r\n" in fake.sent()
    # internal answer at check time: refused, nothing connected
    monkeypatch.setattr(socket, "getaddrinfo", FlipResolver(internal, first=(internal,)))
    with pytest.raises(webpush.PushError):
        webpush.HttpPushSender().send(url, {}, b"x")
    assert fake.connected == [PUBLIC]


def test_ip_classification():
    for ip in INTERNAL + ["2002:7f00:1::1", "2001::1", "224.0.0.1", "ff0e::1", "1.2.3.4%eth0"]:
        assert not net_safety.is_public_ip(ip), ip
    for ip in [PUBLIC, "8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8"]:
        assert net_safety.is_public_ip(ip), ip


# ---- repair round: IPv4 inside IPv6, total deadline, real certificate check -------------


@pytest.mark.parametrize(
    "ip",
    [
        "64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b::c0a8:1", "64:ff9b::169.254.169.254",
        "64:ff9b:1::1", "64:ff9b:1::808:808",  # NAT64 (well-known and local-use)
        "::10.0.0.1", "::8.8.8.8",  # IPv4-compatible
        "::ffff:0:127.0.0.1", "::ffff:0:8.8.8.8",  # SIIT
        "fec0::1", "3fff::1", "2001:20::1", "2001:2f::1", "2001:db8::1", "2002:808:808::1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",  # Teredo
    ],
)  # fmt: skip
def test_ipv4_inside_ipv6_and_special_ranges_are_refused(ip):
    assert not net_safety.is_public_ip(ip), ip


def test_nat64_literal_url_is_refused_and_public_nat64_is_judged_by_its_ipv4():
    for url in ["http://[64:ff9b::7f00:1]/", "http://[64:ff9b::a9fe:a9fe]/", "http://[::a00:1]/"]:
        assert not is_safe_public_url(url), url  # IP literals: no DNS, no network
    assert net_safety.is_public_ip("64:ff9b::808:808")  # NAT64 of a public IPv4


class DripSocket(FakeSocket):
    """Sends one header byte now and then, forever, until it is shut down."""

    def __init__(self):
        super().__init__(b"")
        import threading

        self.stop = threading.Event()

    def shutdown(self, how):
        self.stop.set()

    def makefile(self, mode="rb", *a, **k):
        sock = self

        class Drip(io.RawIOBase):
            def readable(self):
                return True

            def readinto(self, buf):
                if sock.stop.wait(0.05):  # each byte arrives well within the socket timeout
                    raise OSError("socket shut down")
                buf[0:1] = b"X"
                return 1

        return io.BufferedReader(Drip(), buffer_size=1)


def test_slow_drip_server_is_cut_off_by_the_total_deadline(monkeypatch):
    import time

    monkeypatch.setattr(socket, "getaddrinfo", FlipResolver("127.0.0.1"))
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: DripSocket())
    start = time.monotonic()
    with pytest.raises(OSError):
        safe_request("GET", "http://flip.example/", timeout=0.3)
    assert time.monotonic() - start < 3  # ~0.6 s (2 x timeout), not "forever"


def test_web_push_slow_drip_is_cut_off(monkeypatch):
    import time

    monkeypatch.setattr(socket, "getaddrinfo", FlipResolver("10.0.0.5"))
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: DripSocket())
    monkeypatch.setattr(webpush.ssl.SSLContext, "wrap_socket", lambda self, s, **k: s)
    start = time.monotonic()
    with pytest.raises(webpush.PushError):
        webpush.HttpPushSender(timeout=0.3).send("https://web.push.apple.com/x", {}, b"x")
    assert time.monotonic() - start < 3


def _self_signed(tmp_path, name):
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )  # fmt: skip
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )  # fmt: skip
    return str(cert_path), str(key_path)


@pytest.fixture
def local_tls(tmp_path, monkeypatch):
    """A real TLS server on 127.0.0.1 with a certificate for other.example only. Orto's
    connection to the checked fake public IP is sent there (no internet)."""
    import ssl
    import threading

    cert, key = _self_signed(tmp_path, "other.example")
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert, key)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    stop = threading.Event()

    def serve():
        listener.settimeout(0.2)
        while not stop.is_set():
            try:
                raw, _ = listener.accept()
            except OSError:
                continue
            try:
                with server_ctx.wrap_socket(raw, server_side=True) as tls:
                    tls.settimeout(2)
                    tls.recv(65536)
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            except (OSError, ssl.SSLError):
                pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    connected = []

    def to_local(address, timeout=None, source_address=None, *a, **k):
        connected.append(address[0])
        assert address[0] == PUBLIC  # only the checked IP is ever asked for
        sock = socket.socket()  # no name lookup here (getaddrinfo is faked below)
        sock.settimeout(timeout)
        sock.connect(("127.0.0.1", port))
        return sock

    monkeypatch.setattr(socket, "create_connection", to_local)
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p, *a, **k: [_info(PUBLIC, p)])
    yield cert, connected
    stop.set()
    thread.join(2)
    listener.close()


def test_real_tls_wrong_certificate_name_is_refused(local_tls):
    import ssl

    cert, connected = local_tls
    trusting = ssl.create_default_context(cafile=cert)  # trusts the test certificate...
    target = check_public_url("https://flip.example/")
    conn = net_safety.open_pinned(target, 2, context=trusting)
    with pytest.raises(ssl.SSLCertVerificationError):  # ...but it is for another name
        conn.request("GET", "/")
    conn.close()
    # control: the same certificate is accepted for its own name, so the NAME refused it
    target = check_public_url("https://other.example/")
    conn = net_safety.open_pinned(target, 2, context=trusting)
    conn.request("GET", "/")
    assert conn.getresponse().status == 200
    conn.close()
    # default settings (Orto's own requests and web push): an untrusted certificate fails
    with pytest.raises(ssl.SSLError):
        safe_request("GET", "https://flip.example/", timeout=2)
    with pytest.raises(webpush.PushError):
        webpush.HttpPushSender(timeout=2).send("https://web.push.apple.com/x", {}, b"x")
    assert connected and set(connected) == {PUBLIC}
