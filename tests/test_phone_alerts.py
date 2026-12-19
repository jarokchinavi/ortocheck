"""D6c: phone/PC alerts (Web Push). The encryption against the RFC 8291 test vector, the
VAPID JWT, the push-service allowlist, the sealed alert store, turning alerts on from
Settings (password + code + "Are you sure?"), the four alert events with no customer data,
and a failed or slow alert never changing a decision. A fake push sender only: no network.
Made-up data only."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from orto import webpush
from orto.audit import AuditLog, proof, record_decision
from orto.job_card import alerts as alerts_mod, stores
from orto.job_card.alerts import AlertError, Alerts, AlertStore, call_hook
from orto.webpush import FakePushSender, PushError
from tests.dashboard_kit import (
    ADMIN,
    ME,
    PASSWORD,
    code_now,
    field,
    form,
    login,
    make_app,
    page_csrf,
    setup,
)

FCM = "https://fcm.googleapis.com/fcm/send/made-up-device-1"
CUSTOMER = "jane.doe@customer.test"


class Device:
    """A made-up browser: its own P-256 key and auth secret, so checks can read alerts."""

    def __init__(self, endpoint: str = FCM) -> None:
        self.endpoint = endpoint
        self.key = webpush.new_private_key()
        self.auth = os.urandom(16)

    @property
    def p256dh(self) -> str:
        return webpush.b64u(webpush.public_bytes(self.key))

    def read(self, body: bytes) -> dict:
        return json.loads(webpush.decrypt(body, self.key, self.auth))


def app_with_fake(tmp_path, **kw):
    client = make_app(tmp_path, **kw)
    sender = FakePushSender()
    client.app.state.alerts.sender = sender
    client.sender = sender
    return client


def turn_on(client, secret, device: Device):
    """Settings -> "Alerts on this device" -> Are you sure + password + code -> the page's
    script posts the subscription (done here by hand)."""
    token = page_csrf(client)
    r = form(client, "/dashboard/settings/alerts", csrf=token)
    assert r.status_code == 200 and "Are you sure?" in r.text
    assert 'name="password"' in r.text and 'name="code"' in r.text
    client.clock.tick()
    r = form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"),
             password=PASSWORD, code=code_now(client, secret))  # fmt: skip
    assert r.status_code == 200 and "orto-alerts-on" in r.text, r.text
    one_time = r.text.split('data-token="')[1].split('"')[0]
    r2 = form(client, "/dashboard/alerts/add", csrf=token, confirm=one_time,
              endpoint=device.endpoint, p256dh=device.p256dh,
              auth=webpush.b64u(device.auth))  # fmt: skip
    return r, r2


def bodies(client, device: Device) -> list[dict]:
    client.app.state.alerts.flush()
    return [device.read(b) for e, _h, b in client.sender.sent if e == device.endpoint]


# ---- the crypto ------------------------------------------------------------------------------


def test_encryption_matches_the_rfc_8291_test_vector():
    as_private = webpush.private_from_bytes(
        webpush.unb64u("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")
    )
    ua_private = webpush.private_from_bytes(
        webpush.unb64u("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94")
    )
    ua_public = webpush.public_bytes(ua_private)
    assert webpush.b64u(ua_public) == (
        "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
    )
    auth = webpush.unb64u("BTBZMqHH6r4Tts7J_aSIgg")
    salt = webpush.unb64u("DGv6ra1nlYgDCS1FRnbzlw")
    body = webpush.encrypt(
        b"When I grow up, I want to be a watermelon", ua_public, auth, salt, as_private
    )
    assert webpush.b64u(body) == (
        "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocIn"
        "mYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNW"
        "QexSgSxsj_Qulcy4a-fN"
    )
    assert webpush.decrypt(body, ua_private, auth) == b"When I grow up, I want to be a watermelon"
    # a fresh salt and sender key every time; a wrong auth secret cannot read it
    again = webpush.encrypt(b"same", ua_public, auth)
    assert again[:16] != webpush.encrypt(b"same", ua_public, auth)[:16]
    with pytest.raises(Exception):
        webpush.decrypt(again, ua_private, os.urandom(16))
    with pytest.raises(ValueError):
        webpush.encrypt(b"x" * 2000, ua_public, auth)  # alerts are short


def test_vapid_jwt_is_es256_and_short_lived():
    key = webpush.new_private_key()
    now = time.time()
    token = webpush.vapid_jwt(key, "https://fcm.googleapis.com", "mailto:alerts@orto.invalid", now)
    claims = webpush.jwt_ok(token, webpush.public_bytes(key))
    assert claims == {"aud": "https://fcm.googleapis.com", "exp": int(now) + 12 * 3600,
                      "sub": "mailto:alerts@orto.invalid"}  # fmt: skip
    assert claims["exp"] - now <= 24 * 3600  # RFC 8292: at most 24 hours
    assert webpush.jwt_ok(token, webpush.public_bytes(webpush.new_private_key())) is None
    head, body, sig = token.split(".")
    forged = webpush.b64u(json.dumps({"aud": "https://evil.test", "exp": 1, "sub": "x"}).encode())
    assert webpush.jwt_ok(f"{head}.{forged}.{sig}", webpush.public_bytes(key)) is None
    header = webpush.vapid_header(key, FCM, "mailto:alerts@orto.invalid")
    assert (
        header.startswith("vapid t=") and f"k={webpush.b64u(webpush.public_bytes(key))}" in header
    )


# ---- push endpoints --------------------------------------------------------------------------

GOOD = [
    FCM,
    "https://updates.push.services.mozilla.com/wpush/v2/made-up",
    "https://web.push.apple.com/made-up-token",
    "https://wns2-par02p.notify.windows.com/w/?token=made-up",
]
BAD = [
    "http://fcm.googleapis.com/fcm/send/x",  # not https
    "https://push.evil.test/x",  # not a push service
    "https://fcm.googleapis.com.evil.test/x",  # a push host in front of another site
    "https://evilfcm.googleapis.com/x",  # not that host
    "https://notify.windows.com.evil.test/x",
    "https://user@fcm.googleapis.com/x",  # user@host
    "https://fcm.googleapis.com:8443/x",  # odd port
    "https://142.250.0.1/fcm/send/x",  # a raw IP
    "https://127.0.0.1/x",
    "https://fcm.googleapis.com\\@evil.test/x",
    "https://fcm.googleapis.com/x#frag",
    "https://fcm.googleapis.com./x",
    "https://fcm.googleаpis.com/x",  # Cyrillic a
    "javascript:alert(1)",
    "https://fcm.googleapis.com/" + "a" * 1100,
    "",
    None,
]


def test_only_https_endpoints_of_known_push_services_are_used(tmp_path, monkeypatch):
    for url in GOOD:
        assert webpush.endpoint_problem(url) is None, url
    for url in BAD:
        assert webpush.endpoint_problem(url), url

    def no_network(*a, **k):
        raise AssertionError("a refused endpoint must never be connected to")

    monkeypatch.setattr(webpush.http.client, "HTTPSConnection", no_network)
    store = AlertStore(None)
    device = Device()
    for url in BAD:
        with pytest.raises(PushError):
            webpush.HttpPushSender().send(url, {}, b"x")
        with pytest.raises(AlertError):
            store.add(url, device.p256dh, webpush.b64u(device.auth), "Device")
    assert store.devices() == []


class FakeConnection:
    """Stands in for http.client.HTTPSConnection: records what would be sent."""

    made: list = []
    status = 201

    def __init__(self, host, port, timeout=None, context=None):
        self.host = host
        FakeConnection.made.append({"host": host, "port": port, "timeout": timeout,
                                    "context": context})  # fmt: skip

    def request(self, method, path, body=None, headers=None):
        FakeConnection.made[-1].update(method=method, path=path, headers=headers)

    def getresponse(self):
        status = FakeConnection.status

        class R:
            def read(self, n):
                return b""

        r = R()
        r.status = status
        return r

    def close(self):
        pass


def test_http_sender_has_a_short_timeout_and_never_follows_redirects(monkeypatch):
    import socket

    def fake_dns(host, port, *a, **k):  # made-up public test IP, no real network
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_dns)
    monkeypatch.setattr(webpush.http.client, "HTTPSConnection", FakeConnection)
    FakeConnection.made = []
    sender = webpush.HttpPushSender()
    url = "https://web.push.apple.com/made-up?x=1"
    assert sender.send(url, {"TTL": "60"}, b"x") == 201
    sent = FakeConnection.made[-1]
    assert sent["host"] == "web.push.apple.com" and sent["port"] == 443
    assert sent["timeout"] <= 5 and sent["context"] is not None
    assert sent["method"] == "POST" and sent["path"] == "/made-up?x=1"
    for code in (301, 302, 307, 308):  # a redirect is a failure, never followed
        FakeConnection.status = code
        with pytest.raises(PushError):
            sender.send(url, {}, b"x")
        assert len(FakeConnection.made) == 1 + [301, 302, 307, 308].index(code) + 1
    for code in (404, 410):
        FakeConnection.status = code
        with pytest.raises(webpush.SubscriptionGone):
            sender.send(url, {}, b"x")
    FakeConnection.status = 500
    with pytest.raises(PushError):
        sender.send(url, {}, b"x")


# ---- the sealed store ------------------------------------------------------------------------


def test_vapid_keys_are_made_locally_in_a_sealed_store(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"), None)
    path = str(tmp_path / alerts_mod.DEFAULT_FILE)
    store = AlertStore(path, audit)
    public = store.public_key()
    assert len(webpush.unb64u(public)) == 65
    assert oct(os.stat(path + ".key").st_mode & 0o777) == "0o600"
    device = Device()
    device_id = store.add(
        device.endpoint, device.p256dh, webpush.b64u(device.auth), "iPhone, Safari"
    )
    store.close()
    raw = open(path, "rb").read()
    assert webpush.private_bytes(store.private_key) not in raw  # the key is encrypted
    assert device.endpoint.encode() not in raw and b"made-up-device" not in raw
    assert device_id.encode() in raw and len(device_id) == 32  # keyed id, not the address
    again = AlertStore(path, audit)
    assert again.public_key() == public  # the same key after a restart
    assert [d["label"] for d in again.devices()] == ["iPhone, Safari"]
    assert "alerts" in stores.STORES and stores.is_store_file(path)
    # a device row changed outside Orto is not used; deleting the key refuses to start
    conn = sqlite3.connect(path)
    conn.execute("UPDATE devices SET body = ?", ("AAAA" + "B" * 60,))
    conn.commit()
    assert again.subscriptions() == []
    again.close()
    with pytest.raises(ValueError, match="changed outside Orto"):
        AlertStore(path, audit)
    conn.execute("DELETE FROM devices")
    conn.execute("DELETE FROM meta WHERE k = 'vapid'")
    conn.commit()
    conn.close()
    with pytest.raises(ValueError, match="changed outside Orto"):
        AlertStore(path, audit)


def test_devices_are_removable_one_by_one_and_capped(tmp_path):
    store = AlertStore(None)
    ids = []
    for n in range(alerts_mod.MAX_DEVICES):
        d = Device(f"https://fcm.googleapis.com/fcm/send/made-up-{n}")
        ids.append(store.add(d.endpoint, d.p256dh, webpush.b64u(d.auth), f"Device {n}"))
    d = Device("https://fcm.googleapis.com/fcm/send/one-too-many")
    with pytest.raises(AlertError, match="At most"):
        store.add(d.endpoint, d.p256dh, webpush.b64u(d.auth), "x")
    assert store.remove(ids[0]) and not store.remove(ids[0]) and not store.remove("nope")
    assert len(store.devices()) == alerts_mod.MAX_DEVICES - 1
    with pytest.raises(AlertError):
        store.add(FCM, "bm90LWEta2V5", webpush.b64u(os.urandom(16)), "x")  # not a P-256 point
    with pytest.raises(AlertError):
        store.add(FCM, Device().p256dh, webpush.b64u(os.urandom(8)), "x")  # short auth


# ---- turning alerts on from Settings ---------------------------------------------------------


def test_turning_alerts_on_needs_password_code_and_are_you_sure(tmp_path):
    client = app_with_fake(tmp_path)
    secret, _ = setup(client)
    html = client.get("/dashboard/settings").text
    assert "Alerts on this device" in html and "No device gets alerts yet." in html
    # a wrong code: no alert page, nothing stored
    token = page_csrf(client)
    r = form(client, "/dashboard/settings/alerts", csrf=token)
    r = form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"),
             password=PASSWORD, code="000000")  # fmt: skip
    assert r.headers["location"] == "/dashboard/settings?done=badcode"
    device = Device()
    page, added = turn_on(client, secret, device)
    csp = page.headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "worker-src 'self'" in csp
    assert '<script src="/dashboard/alerts-worker.js" defer></script>' in page.text
    assert client.app.state.alerts.store.public_key() in page.text
    assert added.status_code == 200 and "Alerts are on" in added.text
    assert added.headers["content-type"].startswith("text/plain")
    # a test alert went to that device, readable only with its keys
    [test] = bodies(client, device)
    assert {k: test[k] for k in ("title", "body", "kind")} == {
        "title": "Orto", "body": "Alerts are on for this device.", "kind": "test"}  # fmt: skip
    assert test["tag"].startswith("o")  # a one-off is always its own alert
    headers = client.sender.sent[0][1]
    assert headers["Content-Encoding"] == "aes128gcm" and headers["Authorization"].startswith(
        "vapid"
    )
    claims = webpush.jwt_ok(headers["Authorization"].split("t=")[1].split(",")[0],
                            webpush.unb64u(client.app.state.alerts.store.public_key()))  # fmt: skip
    assert claims["aud"] == "https://fcm.googleapis.com" and CUSTOMER not in json.dumps(claims)
    assert claims["sub"] == "https://orto.shop.test"  # site_url, never the owner's email
    html = client.get("/dashboard/settings").text
    assert "Remove" in html and FCM not in html  # the push address is never shown
    # the one-time token works once
    token = page_csrf(client)
    one_time = page.text.split('data-token="')[1].split('"')[0]
    again = form(client, "/dashboard/alerts/add", csrf=token, confirm=one_time,
                 endpoint=Device().endpoint, p256dh=Device().p256dh,
                 auth=webpush.b64u(os.urandom(16)))  # fmt: skip
    assert again.status_code == 400 and len(client.app.state.alerts.store.devices()) == 1


def test_an_endpoint_not_on_the_allowlist_is_refused(tmp_path):
    client = app_with_fake(tmp_path)
    secret, _ = setup(client)
    _page, added = turn_on(client, secret, Device("https://push.evil.test/made-up"))
    assert added.status_code == 400 and "not one Orto knows" in added.text
    assert client.app.state.alerts.store.devices() == [] and client.sender.sent == []


def test_adding_needs_a_login_csrf_and_the_same_site(tmp_path):
    client = app_with_fake(tmp_path)
    setup(client)
    d = Device()
    fields = {"endpoint": d.endpoint, "p256dh": d.p256dh, "auth": webpush.b64u(d.auth)}
    r = form(client, "/dashboard/alerts/add", csrf="wrong", confirm="x", **fields)
    assert r.status_code == 403
    r = form(client, "/dashboard/alerts/add", csrf=page_csrf(client), confirm="x",
             headers={"Sec-Fetch-Site": "cross-site"}, **fields)  # fmt: skip
    assert r.status_code == 403
    r = form(client, "/dashboard/alerts/add", csrf=page_csrf(client), confirm="made-up", **fields)
    assert r.status_code == 400
    assert client.app.state.alerts.store.devices() == []


def test_removing_a_device_asks_are_you_sure(tmp_path):
    client = app_with_fake(tmp_path)
    secret, _ = setup(client)
    turn_on(client, secret, Device())
    [dev] = client.app.state.alerts.store.devices()
    token = page_csrf(client)
    r = form(client, "/dashboard/alerts/remove", csrf=token, device=dev["id"])
    assert r.status_code == 200 and "Are you sure?" in r.text
    assert len(client.app.state.alerts.store.devices()) == 1  # nothing before "Yes"
    r = form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"))
    assert r.headers["location"] == "/dashboard/settings?done=alerts_off"
    assert client.app.state.alerts.store.devices() == []
    audit = client.app.state.audit
    assert audit.with_rule("alerts_device_added") and audit.with_rule("alerts_device_removed")


def test_web_app_files_and_strict_csp_elsewhere(tmp_path):
    client = app_with_fake(tmp_path)
    setup(client)
    manifest = client.get("/dashboard/manifest.webmanifest")
    data = manifest.json()
    assert manifest.headers["content-type"].startswith("application/manifest+json")
    assert data["start_url"] == "/dashboard/" and data["display"] == "standalone"
    for size in ("192", "512"):
        png = client.get(f"/dashboard/icon-{size}.png")
        assert png.status_code == 200 and png.content.startswith(b"\x89PNG")
    assert client.get("/dashboard/icon-7.png").status_code == 404
    js = client.get("/dashboard/alerts-worker.js")
    assert js.headers["content-type"].startswith("text/javascript")
    assert "default-src 'none'" in js.headers["Content-Security-Policy"]
    worker = js.text.split("} else {")[0]
    assert 'openWindow("/dashboard/")' in worker and worker.count("openWindow(") == 2
    assert "fetch(" not in worker and "http" not in worker.replace(
        "https", ""
    )  # opens nothing else
    assert "eval(" not in js.text and "innerHTML" not in js.text and "http://" not in js.text
    # every other page: no script, the strict CSP
    for url in (
        "/dashboard",
        "/dashboard/settings",
        "/dashboard/waiting",
        "/dashboard/logbook",
        "/dashboard/reports",
        "/dashboard/assistants",
    ):
        r = client.get(url)
        csp = r.headers["Content-Security-Policy"]
        assert "script-src" not in csp and "default-src 'none'" in csp, url
        assert "<script" not in r.text.lower(), url
        assert 'rel="manifest"' in r.text


# ---- the alert events, with no customer data -------------------------------------------------


def no_customer_data(alert: dict) -> None:
    text = json.dumps(alert)
    for bad in (CUSTOMER, "acct-", "http", "www", "EUR", "@", "close_account", "shop-bot"):
        assert bad not in text, bad
    assert alert["title"] == "Orto"
    assert alert["body"] in {alerts_mod.waiting_text(n) for n in range(1, 50)} | set(
        alerts_mod.TEXTS.values()
    )


def test_waiting_action_sends_a_count_only(tmp_path):
    client = app_with_fake(tmp_path)
    secret, _ = setup(client)
    device = Device()
    turn_on(client, secret, device)
    d = client.post("/check/action", headers=ME, json={
        "helper_id": "shop-bot", "tool": "close_account",
        "args": {"account": f"acct-4471 for {CUSTOMER}, refund 199 EUR"}}).json()  # fmt: skip
    assert d["state"] == "waiting"
    alerts = [a for a in bodies(client, device) if a["kind"] == "waiting"]
    body = "1 action waits for your Yes or No."
    [alert] = alerts
    assert {k: alert[k] for k in ("title", "body", "kind", "page")} == {
        "title": "Orto", "body": body, "kind": "waiting", "page": "waiting"}  # fmt: skip
    assert alert["tag"] in alert["open"] and alert["tag"].startswith("w")
    no_customer_data(alerts[0])
    # the same action asked again is not a new alert; tapping never answers anything
    client.post("/check/action", headers=ME, json={
        "helper_id": "shop-bot", "tool": "close_account",
        "args": {"account": f"acct-4471 for {CUSTOMER}, refund 199 EUR"}})  # fmt: skip
    assert len([a for a in bodies(client, device) if a["kind"] == "waiting"]) == 1
    assert len(client.get("/approvals/pending", headers=ADMIN).json()["approvals"]) == 1


def test_limit_raise_new_device_and_report_failure_alerts(tmp_path):
    client = app_with_fake(tmp_path)
    secret, _ = setup(client)
    device = Device()
    turn_on(client, secret, device)
    # a limit raise starts (lower first, then back up: the raise waits 24 hours)
    money = "/dashboard/assistants/shop-bot/money"
    for value in ("20", "45"):
        token = page_csrf(client, money)
        r = form(client, money, csrf=token, currency="EUR", **{"free_each:refund": value})
        client.clock.tick()
        r = form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"),
                 password=PASSWORD, code=code_now(client, secret))  # fmt: skip
        assert r.headers["location"].endswith("done=saved")
    kinds = [a["kind"] for a in bodies(client, device)]
    assert kinds.count("limit_raise") == 1
    # a login from the same (known) device: no alert; from a new device: an alert
    assert login(client, secret).status_code == 303
    assert "new_device" not in [a["kind"] for a in bodies(client, device)]
    other = TestClient(client.app, base_url="http://testserver", client=("10.0.0.9", 50000))
    other.clock = client.clock
    assert login(other, secret).status_code == 303
    alerts = bodies(client, device)
    assert [a["kind"] for a in alerts].count("new_device") == 1
    # the monthly report email fails
    monthly = client.app.state.monthly
    assert monthly.notify is client.app.state.alerts

    class Broken:
        configured = True

        def send(self, to, subject, body):
            from orto.mailer import MailError

            raise MailError("made-up failure")

    monthly.mailer = Broken()
    now = datetime.now(timezone.utc)
    y, m = (now.year + now.month // 12, now.month % 12 + 1)
    assert monthly.run_due(datetime(y, m, 2, 8, tzinfo=timezone.utc)) is None
    alerts = bodies(client, device)
    assert [a["kind"] for a in alerts].count("report_failed") == 1
    for alert in alerts:
        no_customer_data(alert)


def test_monthly_report_failure_alert_without_the_dashboard(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"), None)
    record_decision(audit, check="agent_action", allowed=True, reason="made-up", rule="ok")

    class Broken:
        configured = True

        def send(self, *a):
            raise OSError("made-up")

    told = []
    monthly = proof.MonthlyReports(audit, Broken(), lambda: "owner@shop.test")
    monthly.notify = lambda kind, count: told.append(kind)
    now = datetime.now(timezone.utc)
    y, m = (now.year + now.month // 12, now.month % 12 + 1)
    assert monthly.run_due(datetime(y, m, 2, 8, tzinfo=timezone.utc)) is None
    assert told == ["report_failed"]
    monthly.notify = lambda kind, count: 1 / 0  # a broken hook changes nothing
    assert monthly.run_due(datetime(y, m, 3, 8, tzinfo=timezone.utc)) is None


# ---- failures never block or allow an action -------------------------------------------------


def test_a_send_failure_never_blocks_or_allows_an_action(tmp_path):
    client = app_with_fake(tmp_path)
    secret, _ = setup(client)
    turn_on(client, secret, Device())
    for fail in (PushError("made-up"), RuntimeError("made-up"), OSError("made-up")):
        client.app.state.alerts.sender = FakePushSender(fail=fail)
        client.app.state.alerts.gap = 0
        d = client.post("/check/action", headers=ME, json={"helper_id": "shop-bot",
                        "tool": "close_account", "args": {"account": f"acc-{id(fail)}"}}).json()  # fmt: skip
        assert d["state"] == "waiting"  # still waits for a person: not allowed, not blocked
        ok = client.post("/check/action", headers=ME, json={"helper_id": "shop-bot",
                         "tool": "search_docs", "args": {"q": "hours"}}).json()  # fmt: skip
        assert ok["allowed"] is True
        bad = client.post("/check/action", headers=ME, json={"helper_id": "shop-bot",
                          "tool": "delete_everything", "args": {}}).json()  # fmt: skip
        assert bad["allowed"] is False
        client.app.state.alerts.flush()
    assert client.app.state.alerts.failures >= 3
    assert len(client.app.state.alerts.store.devices()) == 1  # a failure forgets nothing


def test_a_slow_push_service_never_delays_an_action(tmp_path):
    client = app_with_fake(tmp_path)
    secret, _ = setup(client)
    turn_on(client, secret, Device())
    client.app.state.alerts.flush()

    class Slow(FakePushSender):
        def send(self, *a):
            time.sleep(1.5)
            return super().send(*a)

    client.app.state.alerts.sender = Slow()
    start = time.monotonic()
    d = client.post("/check/action", headers=ME, json={"helper_id": "shop-bot",
                    "tool": "close_account", "args": {"account": "acc-slow"}}).json()  # fmt: skip
    assert d["state"] == "waiting" and time.monotonic() - start < 1.0
    assert client.app.state.alerts.flush(5)


def test_hooks_and_queue_never_raise(tmp_path):
    call_hook(lambda kind, count: 1 / 0, "waiting")  # swallowed
    call_hook(None, "waiting")
    store = AlertStore(None)
    alerts = Alerts(store, FakePushSender(), "mailto:alerts@orto.invalid")
    alerts.notify("made-up-kind")  # unknown kinds are ignored
    for _ in range(500):  # a flood: never raises, never waits
        alerts.notify("test")
    assert alerts.flush(5)


def test_a_gone_subscription_is_forgotten_and_alerts_are_spaced(tmp_path):
    store = AlertStore(None)
    device = Device()
    store.add(device.endpoint, device.p256dh, webpush.b64u(device.auth), "Device")
    sender = FakePushSender(fail=webpush.SubscriptionGone("made-up"))
    alerts = Alerts(store, sender, "mailto:alerts@orto.invalid")
    assert alerts.send_now("waiting", 2) == 0 and store.devices() == []
    store.add(device.endpoint, device.p256dh, webpush.b64u(device.auth), "Device")
    alerts.sender = FakePushSender()
    alerts.notify("waiting", 2)
    alerts.notify("waiting", 3)  # within a minute: skipped
    alerts.flush()
    assert [device.read(b)["body"] for _e, _h, b in alerts.sender.sent] == [
        "2 actions wait for your Yes or No."
    ]


def test_manifest_scope_start_url_worker_scope_and_tap_url_agree(tmp_path):
    """start_url outside scope makes browsers fall back to scope "/" (the whole site)."""
    import re

    client = app_with_fake(tmp_path)
    setup(client)
    data = client.get("/dashboard/manifest.webmanifest").json()
    scope, start = data["scope"], data["start_url"]
    assert scope == "/dashboard/" and start.startswith(scope)
    js = client.get("/dashboard/alerts-worker.js").text
    assert re.findall(r'scope: "([^"]+)"', js) == [scope]  # the service worker's scope
    assert re.findall(r'register\("([^"]+)"', js) == ["/dashboard/alerts-worker.js"]
    taps = re.findall(r'openWindow\("([^"]+)"\)', js)
    assert taps and all(t.startswith(scope) for t in taps)
    for icon in data["icons"]:
        assert icon["src"].startswith(scope)
    # the start page and the tap page work (the dashboard, or its login when logged out)
    assert client.get(start).status_code == 200 and "Changes map" in client.get(start).text
    fresh = TestClient(client.app, base_url="http://testserver", client=("10.0.0.8", 50000))
    r = fresh.get(start, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/dashboard/login"


# ---- alerts pile up: one per waiting thing, finished ones are replaced (Owner, Dec 7) ----


def _pile(tmp_path):
    store = AlertStore(None)
    device = Device()
    store.add(device.endpoint, device.p256dh, webpush.b64u(device.auth), "Device")
    alerts = Alerts(store, FakePushSender(), "mailto:alerts@orto.invalid")
    waiting = {"ap_secretid1": 1, "ap_secretid2": 1}
    alerts.watch("waiting", lambda: list(waiting))
    alerts.watch("payee_trust", lambda: ["pe_DE89370400440532013000"])
    return store, device, alerts, waiting


def _sent(alerts, device):
    return [device.read(b) for _e, _h, b in alerts.sender.sent]


def test_each_waiting_thing_gets_its_own_opaque_tag_and_is_alerted_once(tmp_path):
    _store, device, alerts, _w = _pile(tmp_path)
    alerts.notify("waiting")
    alerts.flush()
    alerts.notify("waiting")  # nothing new: no second alert for the same thing
    alerts.notify("payee_trust")
    alerts.flush()
    msgs = _sent(alerts, device)
    assert len(msgs) == 3
    tags = [m["tag"] for m in msgs]
    assert len(set(tags)) == 3 and all(t.startswith("w") for t in tags)
    for m in msgs:
        assert set(m["open"]) == set(tags) and m["page"] == "waiting"
    raw = json.dumps(msgs)
    for secret in ("ap_secretid", "DE89", "pe_"):
        assert secret not in raw


def test_answering_one_replaces_its_alert_with_a_quiet_note(tmp_path):
    _store, device, alerts, waiting = _pile(tmp_path)
    alerts.notify("waiting")
    alerts.flush()
    first = _sent(alerts, device)
    del waiting["ap_secretid1"]
    alerts.finished("waiting", "ap_secretid1", "answered")
    alerts.flush()
    note = _sent(alerts, device)[2]
    assert note["kind"] == "done" and note["body"] == "Done: answered." and note["silent"]
    assert note["tag"] == first[0]["tag"] and note["tag"] not in note["open"]
    assert first[1]["tag"] in note["open"] and len(note["open"]) == 2
    alerts.notify("sync")  # nothing finished since: no extra push
    alerts.flush()
    assert len(_sent(alerts, device)) == 3
    del waiting["ap_secretid2"]  # expires by itself, found by the poll
    alerts.sync_now()
    assert _sent(alerts, device)[3]["body"] == "No longer waiting."


def test_one_off_kinds_stay_separate_and_a_failing_source_closes_nothing(tmp_path):
    store, device, alerts, waiting = _pile(tmp_path)
    alerts.notify("store_reset")
    alerts.notify("new_device")
    alerts.flush()
    msgs = _sent(alerts, device)
    assert len(msgs) == 2 and msgs[0]["tag"] != msgs[1]["tag"]
    assert msgs[0]["tag"].startswith("o") and msgs[0]["body"] == alerts_mod.TEXTS["store_reset"]
    alerts.notify("waiting")
    alerts.flush()
    waiting.clear()
    alerts.watch("waiting", lambda: 1 / 0)
    assert alerts.sync_now() == 0


def test_alert_limit_five_items_then_one_summary(tmp_path):
    store = AlertStore(None)
    device = Device()
    store.add(device.endpoint, device.p256dh, webpush.b64u(device.auth), "Device")
    alerts = Alerts(store, FakePushSender(), "mailto:alerts@orto.invalid")
    waiting = {f"ap_secret{i}": 1 for i in range(7)}
    alerts.watch("waiting", lambda: list(waiting))
    alerts.notify("waiting")
    alerts.flush()
    msgs = _sent(alerts, device)
    items = [m for m in msgs if m["kind"] == "waiting"]
    more = [m for m in msgs if m["kind"] == "more"]
    assert len(items) == 5 and len(more) == 1
    assert more[0]["body"] == "2 more actions wait for your Yes or No."
    assert more[0]["tag"] == alerts_mod.SUMMARY_TAG and "silent" not in more[0]
    assert alerts_mod.SUMMARY_TAG in more[0]["open"]
    waiting["ap_secret7"] = 1  # one more arrives: summary goes up, no 6th item alert
    alerts.notify("waiting")
    alerts.flush()
    msgs = _sent(alerts, device)[6:]
    assert [m["kind"] for m in msgs] == ["more"]
    assert msgs[0]["body"] == "3 more actions wait for your Yes or No." and "silent" not in msgs[0]
    # a shown one finishes: its note only, nobody is promoted, the summary stays
    del waiting["ap_secret0"]
    alerts.finished("waiting", "ap_secret0", "answered")
    alerts.flush()
    msgs = _sent(alerts, device)[7:]
    assert [m["kind"] for m in msgs] == ["done"] and alerts_mod.SUMMARY_TAG in msgs[0]["open"]
    # one extra finishes: quiet update to "2 more"
    del waiting["ap_secret7"]
    alerts.sync_now()
    last = _sent(alerts, device)[-1]
    assert last["kind"] == "more" and last["silent"] and last["body"].startswith("2 more")
    # the extras finish: a quiet note replaces the summary
    del waiting["ap_secret5"], waiting["ap_secret6"]
    alerts.sync_now()
    last = _sent(alerts, device)[-1]
    assert last["kind"] == "done" and last["tag"] == alerts_mod.SUMMARY_TAG and last["silent"]
    assert last["body"] == "No longer waiting." and alerts_mod.SUMMARY_TAG not in last["open"]
    raw = json.dumps(_sent(alerts, device))
    assert "ap_secret" not in raw
    assert alerts_mod.more_text(1) == "1 more action waits for your Yes or No."
