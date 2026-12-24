"""Shared set-up for the dashboard checks (D6a). Made-up data only; email goes to a
MemoryMailer (nothing is sent)."""

from __future__ import annotations

import os
import re
import time
from urllib.parse import urlencode

from orto import two_step
from orto.mailer import MemoryMailer
from tests.conftest import API_TOKEN

BASE = {
    "tools": {
        "search_docs": {},
        "issue_refund": {},
        "close_account": {},
    },
    "resolve_dns": False,
}
CARD = """\
helper: shop-bot
job id: shop-2026
job: Answers questions and gives refunds.
mode: enforce
ends on: 2099-12-31
may use search_docs
may use close_account
may refund with issue_refund
may refund without asking up to 50 EUR each, 120 EUR per day
never more than 200 EUR each
needs a person for: close_account
"""
HELPER_TOKEN = "made-up-helper-token-0d6a"
ME = {"Authorization": "Bearer " + HELPER_TOKEN}
ADMIN = {"Authorization": "Bearer " + API_TOKEN}
EMAIL = "owner@shop.test"
PASSWORD = "green kettle on a quiet hill"
SITE = "https://orto.shop.test"


class Clock:
    """One shared fake clock for the account store and the money limit stores."""

    def __init__(self) -> None:
        self.now = time.time()

    def __call__(self) -> float:
        return self.now

    def tick(self, seconds: float = 31) -> None:
        self.now += seconds


class FixedClock(Clock):
    """The same clock, starting at a fixed time (for checks that name dates)."""

    def __init__(self) -> None:
        self.now = 1_900_000_000.0


def make_app(
    tmp_path,
    https=False,
    ip="10.0.0.1",
    site_url=SITE,
    mailer=None,
    clock=None,
    policy=BASE,
    switch_on=None,
):
    from fastapi import FastAPI  # pyright: ignore[reportMissingImports]
    from fastapi.testclient import TestClient  # pyright: ignore[reportMissingImports]
    from orto_api.app.app import register_routes
    from orto_api.app.config import AuditConfig, AuthConfig, Config, DashboardConfig

    path = tmp_path / "shop.card"
    if not path.exists():
        path.write_text(CARD)
    config = Config(
        input_scanners=[],
        output_scanners=[],
        auth=AuthConfig(type="http_bearer", token=API_TOKEN),
        agent_guard=policy,
        job_cards=[str(path)],
        helper_tokens=[{"token": HELPER_TOKEN, "helpers": ["shop-bot"]}],  # pyright: ignore
        audit=AuditConfig(path=str(tmp_path / "audit.db")),
        dashboard=DashboardConfig(
            site_url=site_url, **({} if switch_on is None else {"switch_on": switch_on})
        ),
    )
    app = FastAPI()
    mailer = mailer if mailer is not None else MemoryMailer()
    register_routes(app, config, lambda: [], lambda: [], mailer=mailer)
    app.state.accounts.scrypt_n = 2**10  # fast in checks (the real cost is 2**15)
    clock = clock or Clock()
    app.state.accounts.clock = clock
    for store in limit_stores(app):
        store.clock = clock
    if getattr(app.state, "switched_on", None) is not None:
        app.state.switched_on.store.clock = clock
    if getattr(app.state, "card_changes", None) is not None:
        app.state.card_changes.clock = clock
    installed = ip == "127.0.0.1" or os.environ.get("ORTO_DESKTOP") == "1"
    name = "127.0.0.1" if installed else "testserver"
    base = f"https://{name}" if https else f"http://{name}"
    client = TestClient(app, base_url=base, client=(ip, 50000))
    client.clock = clock
    client.mailer = mailer
    return client


def logged_in_client(tmp_path):
    """A test app with the owner set up and logged in (approvals on the test clock)."""
    client = make_app(tmp_path)
    secret, _codes = setup(client)
    assert login(client, secret).status_code == 303
    client.app.state.approvals.clock = client.clock  # pyright: ignore
    return client


def limit_stores(app):
    return app.state.limit_stores()


def form(client, url, headers=None, **fields):
    """A form POST as a browser sends it (Sec-Fetch-Site: same-origin, unless given)."""
    sent = {"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin"}
    return client.post(
        url, content=urlencode(fields), headers={**sent, **(headers or {})}, follow_redirects=False
    )


def field(html: str, name: str) -> str:
    marker = f'name="{name}" value="'
    start = html.index(marker) + len(marker)
    return html[start : html.index('"', start)]


def csrf(html: str) -> str:
    return field(html, "csrf")


def secret_of(html: str) -> str:
    found = re.search(r'<p class="code big">([A-Z2-7 ]+)</p>', html)
    return found.group(1).replace(" ", "")  # pyright: ignore


def code_now(client, secret: str) -> str:
    return two_step.totp_at(secret, two_step.totp_step(client.clock()))


def backup_codes_of(html: str) -> list[str]:
    return re.findall(r"<span>([a-z2-9]{4}-[a-z2-9]{4})</span>", html)


def setup(client, email=EMAIL, password=PASSWORD):
    """Make the account and set up the authenticator: (secret, backup codes)."""
    code = client.app.state.accounts.new_setup_code()
    r = form(client, "/dashboard/setup", setup_code=code, email=email, password=password,
             password2=password)  # fmt: skip
    assert r.status_code == 303, r.text
    page = client.get("/dashboard/setup/two-step").text
    secret = secret_of(page)
    r = form(client, "/dashboard/setup/two-step", csrf=csrf(page), code=code_now(client, secret))
    assert r.status_code == 303 and r.headers["location"] == "/dashboard/backup-codes"
    r = client.get("/dashboard/backup-codes")
    assert r.status_code == 200 and "Your backup codes" in r.text
    codes = backup_codes_of(r.text)
    assert len(codes) == 10
    client.clock.tick()
    return secret, codes


def login(client, secret, email=EMAIL, password=PASSWORD, code=None):
    """Both steps; returns the last response (303 to /dashboard when it worked)."""
    if code is None:
        client.clock.tick()  # a fresh 30-second window (a code works once)
    r = form(client, "/dashboard/login", email=email, password=password)
    if r.status_code != 303:
        return r
    page = client.get("/dashboard/login/second").text
    r = form(client, "/dashboard/login/second", csrf=csrf(page),
             code=code if code is not None else code_now(client, secret))  # fmt: skip
    client.clock.tick()
    return r


def page_csrf(client, url="/dashboard/settings") -> str:
    return csrf(client.get(url).text)


def wrong(r, key: str) -> bool:
    """A wrong PIN, password or code: either the SAME "Are you sure?" page again (400, round 1
    of the UX fixes) or, where no page can be shown again, the redirect with ?done=<key>.
    Nothing is changed either way (each check asserts that itself)."""
    if r.status_code == 400:
        return "Are you sure?" in r.text and "not right" in r.text
    return r.status_code == 303 and r.headers.get("location", "").endswith(key)
