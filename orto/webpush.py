"""Web Push for the dashboard's phone/PC alerts, written on top of `cryptography` only.

- VAPID (RFC 8292): Orto makes its own P-256 key pair locally (no account anywhere) and
  signs a short ES256 JWT for each push service it talks to.
- Message encryption (RFC 8291 with the aes128gcm content coding of RFC 8188): only the
  device that subscribed can read an alert; the push service sees bytes only.
- Endpoints: https only, port 443, no user@host, and only the hosts of the known push
  services (Google FCM, Mozilla, Apple, Microsoft Windows). Anything else is refused before
  any connection is made.
- HttpPushSender: one POST with http.client (it never follows redirects), a short timeout,
  certificate checks. The push host is looked up once, every IP must be public, and the
  socket goes to exactly a checked IP (no DNS rebinding; SNI/certificate use the name). FakePushSender keeps what would be sent (checks use it; no network).
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import ssl
import struct
import threading
import time
from typing import Any
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from orto.net_safety import UnsafeAddress, pin_connection, resolve_public, total_deadline

RECORD_SIZE = 4096
MAX_PLAINTEXT = 1024  # alerts are a few words; a push service accepts ~4 KB
JWT_SECONDS = 12 * 3600  # RFC 8292: at most 24 hours
SEND_TIMEOUT = 5.0
MAX_ENDPOINT = 1024

# The push services of the browsers people use. A host matches exactly, or (for an entry
# that starts with a dot) as a sub-domain of it.
PUSH_HOSTS = (
    "fcm.googleapis.com",  # Chrome, Edge on Android, Samsung Internet, Opera
    "updates.push.services.mozilla.com",  # Firefox
    ".push.services.mozilla.com",
    "web.push.apple.com",  # Safari (macOS, iPhone/iPad home-screen apps)
    ".push.apple.com",
    ".notify.windows.com",  # Edge on Windows (WNS)
)


class PushError(RuntimeError):
    """A push could not be sent (refused endpoint, network, or the service said no)."""


class SubscriptionGone(PushError):
    """The push service says this device's subscription no longer exists (404/410)."""


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64u(text: str) -> bytes:
    if type(text) is not str or not text.isascii():
        raise ValueError("not base64url text")
    text = text.strip()
    if any(c in text for c in "+/") or len(text) > 4096:
        raise ValueError("not base64url text")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# ---- endpoints -------------------------------------------------------------------------------


def endpoint_problem(endpoint: Any) -> str | None:
    """Why a push endpoint is refused, in plain words; None = it may be used."""
    if type(endpoint) is not str or not endpoint or len(endpoint) > MAX_ENDPOINT:
        return "The push address is missing or too long."
    if not endpoint.isascii() or any(c <= " " or c in "\\\x7f" for c in endpoint):
        return "The push address has characters a push address never has."
    try:
        parts = urlsplit(endpoint)
        port = parts.port
    except ValueError:
        return "The push address cannot be read."
    if parts.scheme != "https":
        return "Push addresses must use https."
    if "@" in parts.netloc or parts.username is not None:
        return "The push address must not hold a user name."
    if port not in (None, 443):
        return "The push address must use the normal https port."
    host = (parts.hostname or "").lower()
    if not host or host.endswith(".") or parts.fragment or not parts.path.startswith("/"):
        return "The push address cannot be read."
    if not any(host == h if not h.startswith(".") else host.endswith(h) for h in PUSH_HOSTS):
        return "That push service is not one Orto knows (Google, Mozilla, Apple, Microsoft)."
    return None


def audience(endpoint: str) -> str:
    parts = urlsplit(endpoint)
    return f"https://{(parts.hostname or '').lower()}"


# ---- VAPID (RFC 8292) ------------------------------------------------------------------------


def new_private_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def private_bytes(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_numbers().private_value.to_bytes(32, "big")


def private_from_bytes(raw: bytes) -> ec.EllipticCurvePrivateKey:
    if len(raw) != 32:
        raise ValueError("a P-256 private key is 32 bytes")
    return ec.derive_private_key(int.from_bytes(raw, "big"), ec.SECP256R1())


def public_bytes(key: ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey) -> bytes:
    """The uncompressed point (65 bytes), as browsers want it (applicationServerKey)."""
    pub = key.public_key() if isinstance(key, ec.EllipticCurvePrivateKey) else key
    return pub.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def public_from_bytes(raw: bytes) -> ec.EllipticCurvePublicKey:
    """A device's P-256 key (65 bytes, uncompressed); raises ValueError if not on the curve."""
    if len(raw) != 65 or raw[0] != 4:
        raise ValueError("a device key is an uncompressed P-256 point (65 bytes)")
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)


def vapid_jwt(key: ec.EllipticCurvePrivateKey, aud: str, sub: str, now: float | None = None) -> str:
    """An ES256 JWT for one push service (aud), valid JWT_SECONDS."""
    now = time.time() if now is None else now
    header = b64u(json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode())
    claims = {"aud": aud, "exp": int(now) + JWT_SECONDS, "sub": sub}
    body = b64u(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = f"{header}.{body}".encode("ascii")
    r, s = decode_dss_signature(key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
    return f"{header}.{body}.{b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def jwt_ok(token: str, public: bytes) -> dict[str, Any] | None:
    """The claims of a VAPID JWT whose ES256 signature checks out with `public`, else None."""
    try:
        header, body, sig = token.split(".")
        raw = unb64u(sig)
        if len(raw) != 64:
            return None
        der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        public_from_bytes(public).verify(
            der, f"{header}.{body}".encode("ascii"), ec.ECDSA(hashes.SHA256())
        )
        if json.loads(unb64u(header)) != {"typ": "JWT", "alg": "ES256"}:
            return None
        return json.loads(unb64u(body))
    except (ValueError, InvalidSignature):
        return None


def vapid_header(key: ec.EllipticCurvePrivateKey, endpoint: str, sub: str) -> str:
    return f"vapid t={vapid_jwt(key, audience(endpoint), sub)}, k={b64u(public_bytes(key))}"


# ---- message encryption (RFC 8291 + RFC 8188 aes128gcm) --------------------------------------


def _hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def _keys(
    secret: bytes, auth: bytes, ua_public: bytes, as_public: bytes, salt: bytes
) -> tuple[bytes, bytes]:
    key_info = b"WebPush: info\x00" + ua_public + as_public
    ikm = _hkdf(auth, secret, key_info, 32)
    cek = _hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = _hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12)
    return cek, nonce


def encrypt(
    plaintext: bytes,
    ua_public: bytes,
    auth: bytes,
    salt: bytes | None = None,
    as_private: ec.EllipticCurvePrivateKey | None = None,
) -> bytes:
    """The aes128gcm body for one device (its p256dh key and auth secret). A fresh sender
    key and salt every time; `salt` and `as_private` are only given by the RFC check."""
    if len(plaintext) > MAX_PLAINTEXT:
        raise ValueError("alert too long")
    if len(auth) != 16:
        raise ValueError("the device's auth secret is 16 bytes")
    salt = os.urandom(16) if salt is None else salt
    as_private = new_private_key() if as_private is None else as_private
    as_public = public_bytes(as_private)
    secret = as_private.exchange(ec.ECDH(), public_from_bytes(ua_public))
    cek, nonce = _keys(secret, auth, ua_public, as_public, salt)
    record = AESGCM(cek).encrypt(nonce, plaintext + b"\x02", None)  # one record, last
    header = salt + struct.pack("!IB", RECORD_SIZE, len(as_public)) + as_public
    return header + record


def decrypt(body: bytes, ua_private: ec.EllipticCurvePrivateKey, auth: bytes) -> bytes:
    """The device's side (used by the checks): one-record aes128gcm body -> plaintext."""
    salt, (rs, idlen) = body[:16], struct.unpack("!IB", body[16:21])
    as_public = body[21 : 21 + idlen]
    if rs < 18 or idlen != 65:
        raise ValueError("bad aes128gcm header")
    secret = ua_private.exchange(ec.ECDH(), public_from_bytes(as_public))
    cek, nonce = _keys(secret, auth, public_bytes(ua_private), as_public, salt)
    data = AESGCM(cek).decrypt(nonce, body[21 + idlen :], None).rstrip(b"\x00")
    if not data.endswith(b"\x02"):
        raise ValueError("bad padding")
    return data[:-1]


# ---- sending ---------------------------------------------------------------------------------


def build_request(
    endpoint: str, ua_public: bytes, auth: bytes, payload: bytes,
    key: ec.EllipticCurvePrivateKey, sub: str, ttl: int = 3600,
) -> tuple[dict[str, str], bytes]:  # fmt: skip
    """(headers, body) of one push; raises PushError for a refused endpoint."""
    problem = endpoint_problem(endpoint)
    if problem:
        raise PushError(problem)
    body = encrypt(payload, ua_public, auth)
    headers = {
        "TTL": str(int(ttl)),
        "Urgency": "high",
        "Content-Encoding": "aes128gcm",
        "Content-Type": "application/octet-stream",
        "Content-Length": str(len(body)),
        "Authorization": vapid_header(key, endpoint, sub),
    }
    return headers, body


class HttpPushSender:
    """One https POST per alert: never follows a redirect, short timeout, checked
    certificates, the endpoint re-checked against the push-service list right here."""

    def __init__(self, timeout: float = SEND_TIMEOUT) -> None:
        self.timeout = timeout

    def send(self, endpoint: str, headers: dict[str, str], body: bytes) -> int:
        problem = endpoint_problem(endpoint)
        if problem:
            raise PushError(problem)
        parts = urlsplit(endpoint)
        host = (parts.hostname or "").lower()
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        try:
            ips = resolve_public(host, 443)  # looked up once; connect only to these IPs
        except UnsafeAddress:
            raise PushError("The push service's address is not a public address.") from None
        conn = http.client.HTTPSConnection(
            host, 443, timeout=self.timeout, context=ssl.create_default_context()
        )
        try:
            pin_connection(conn, ips)
        except UnsafeAddress:
            conn.close()
            raise PushError("The push service's address is not a public address.") from None
        try:
            with total_deadline(conn, 2 * self.timeout):  # whole request, not per read
                conn.request("POST", path, body=body, headers=headers)
                resp = conn.getresponse()
                resp.read(4096)
                code = resp.status
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            raise PushError(f"The push service could not be reached ({type(exc).__name__}).")
        finally:
            conn.close()
        if code in (404, 410):
            raise SubscriptionGone("This device's alerts were switched off in its browser.")
        if not 200 <= code < 300:  # 3xx included: a redirect is never followed
            raise PushError(f"The push service said no (HTTP {code}).")
        return code


class FakePushSender:
    """Sends nothing: keeps (endpoint, headers, body) in `sent`. `fail` = an exception to
    raise instead (to check that a failed alert changes nothing)."""

    def __init__(self, fail: BaseException | None = None) -> None:
        self.sent: list[tuple[str, dict[str, str], bytes]] = []
        self.fail = fail
        self._lock = threading.Lock()

    def send(self, endpoint: str, headers: dict[str, str], body: bytes) -> int:
        problem = endpoint_problem(endpoint)
        if problem:
            raise PushError(problem)
        if self.fail is not None:
            raise self.fail
        with self._lock:
            self.sent.append((endpoint, dict(headers), body))
        return 201
