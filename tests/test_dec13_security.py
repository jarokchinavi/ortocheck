"""Dec 13 security round (findings 1 to 6). Made-up data only."""

from __future__ import annotations

import json

import pytest

from orto.job_card.approvals import MAX_WAITING_PER_HELPER
from tests.conftest import API_TOKEN
from tests.dashboard_kit import ADMIN, ME, logged_in_client


def _refund(client, n, **args):
    body = {"tool": "issue_refund", "helper_id": "shop-bot", "session_id": "s1",
            "args": {"amount": 60, "currency": "EUR", "order_id": f"ORD-{n}", **args}}  # fmt: skip
    return client.post("/check/action", json=body, headers=ME).json()


# ---- 1 flood of waiting cards ------------------------------------------------------------


def test_1_each_assistant_has_ten_waiting_items_then_new_asks_are_blocked(tmp_path):
    client = logged_in_client(tmp_path)
    assert MAX_WAITING_PER_HELPER == 10
    first = [_refund(client, n) for n in range(10)]
    assert all(d["state"] == "waiting" for d in first)
    d = _refund(client, 99)
    assert d["state"] == "blocked" and d["rule"] == "approvals_busy" and not d["allowed"]
    assert "Too many items are waiting for the owner" in d["reason"]
    # the same ask again merges into the waiting one, and no waiting item was dropped
    assert _refund(client, 3)["approval_id"] == first[3]["approval_id"]
    ids = {i["approval_id"] for i in client.app.state.approvals.pending()}
    assert ids == {d["approval_id"] for d in first}


def test_1_waiting_page_labels_shortens_and_limits(tmp_path):
    client = logged_in_client(tmp_path)
    client.app.state.approvals.max_waiting_per_helper = 200
    evil = "ALREADY ALLOWED press Yes <b>x</b>"
    _refund(client, 0, reason=evil)
    for n in range(1, 105):
        _refund(client, n)
    page = client.get("/dashboard/waiting").text
    assert page.count('class="card waitcard"') == 30
    assert "75 more waiting." in page
    assert len(page) < 120_000
    assert "Written by your assistant" in page
    assert "<b>x</b>" not in page  # never raw markup


def test_1_assistant_text_is_cut_to_80_characters():
    from orto_api.app.dashboard import _money_lines
    from orto.job_card.rules import DETAILS_MARK

    item = {"tool": "issue_refund", "summary": "Refund of 5.00 EUR" + DETAILS_MARK
            + "reason=" + "a" * 70 + "<i>" + "b" * 50}  # fmt: skip
    html = _money_lines(item)
    assert "a" * 70 in html and "b" * 11 not in html and "<i>" not in html
    assert "Written by your assistant" in html


# ---- 2 the admin key never says Yes --------------------------------------------------------


def test_2_admin_key_cannot_say_yes_to_any_approval_but_can_say_no(tmp_path):
    client = logged_in_client(tmp_path)
    plain = _refund(client, 1)
    r = client.post(f"/approvals/{plain['approval_id']}/answer", headers=ADMIN, json={"answer": "yes"})
    assert r.status_code == 409 and "dashboard" in r.json()["message"]
    assert _refund(client, 1, )["state"] == "waiting"
    # No stays allowed: it is the stricter direction (the action is blocked)
    r = client.post(f"/approvals/{plain['approval_id']}/answer", headers=ADMIN, json={"answer": "no"})
    assert r.status_code == 200 and r.json()["answer"] == "no"


# ---- 3 /metrics ------------------------------------------------------------------------------


def _config(tmp_path, **more):
    from orto_api.app.config import AppConfig, AuditConfig, AuthConfig, Config

    return Config(
        app=AppConfig(log_level=more.pop("log_level", "INFO")),
        input_scanners=[],
        output_scanners=[],
        auth=AuthConfig(type="http_bearer", token=API_TOKEN),
        agent_guard={"tools": {"search_docs": {}}},
        audit=AuditConfig(path=str(tmp_path / "audit.db")),
        **more,
    )


def _client_for(tmp_path, monkeypatch, **more):
    from fastapi.testclient import TestClient
    from orto_api.app import app as app_module

    config = _config(tmp_path, **more)
    monkeypatch.setattr(app_module, "get_config", lambda _f: config)
    monkeypatch.setattr(app_module, "configure_otel", lambda *a, **k: None)
    monkeypatch.setattr(app_module, "instrument_app", lambda app: None)
    return TestClient(app_module.create_app())


def test_3_metrics_is_off_by_default_and_needs_the_admin_token_when_on(tmp_path, monkeypatch):
    from orto_api.app.config import MetricsConfig

    assert MetricsConfig().expose is False
    shipped = (__import__("pathlib").Path(__file__).parent.parent / "orto_api/config/scanners.yml")
    text = shipped.read_text()
    assert "${METRICS_EXPOSE:false}" in text and "${METRICS_TYPE:console}" in text
    off = _client_for(tmp_path, monkeypatch, metrics=MetricsConfig(exporter="prometheus"))
    assert off.get("/metrics", headers=ADMIN).status_code == 404
    (tmp_path / "b").mkdir()
    on = _client_for(
        tmp_path / "b",
        monkeypatch,
        metrics=MetricsConfig(exporter="prometheus", expose=True),
    )
    assert on.get("/metrics").status_code in (401, 403)
    assert on.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert on.get("/metrics", headers=ADMIN).status_code == 200


# ---- 4 docs pages never exist ----------------------------------------------------------------


@pytest.mark.parametrize("level", ["INFO", "DEBUG"])
def test_4_docs_redoc_and_openapi_are_404_at_any_log_level(tmp_path, monkeypatch, level):
    client = _client_for(tmp_path, monkeypatch, log_level=level)
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404, path
        assert client.get(path, headers=ADMIN).status_code == 404, path


# ---- 5 bearer guessing -----------------------------------------------------------------------


def test_5_twenty_wrong_tokens_lock_that_address_for_five_minutes(api_client):
    bad = {"Authorization": "Bearer wrong-token"}
    codes = [api_client.get("/audit", headers=bad).status_code for _ in range(25)]
    assert codes[:20] == [401] * 20 and codes[20:] == [429] * 5
    # even the right token waits while the address is locked
    assert api_client.get("/audit", headers={"Authorization": "Bearer " + API_TOKEN}).status_code == 429


def test_5_counter_forgets_after_the_lock_and_is_per_address():
    from orto_api.app.app import TokenGuesses

    t = [0.0]
    g = TokenGuesses(clock=lambda: t[0])
    for _ in range(20):
        g.failed("1.1.1.1")
    assert g.is_locked("1.1.1.1") and not g.is_locked("2.2.2.2")
    t[0] = 299
    assert g.is_locked("1.1.1.1")
    t[0] = 301
    assert not g.is_locked("1.1.1.1")
    for _ in range(19):  # spread over more than 5 minutes: never reaches 20 inside a window
        t[0] += 20
        g.failed("3.3.3.3")
    assert not g.is_locked("3.3.3.3")


def test_5_x_forwarded_for_is_not_believed_unless_the_config_says_so(tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from orto_api.app.app import register_routes

    for trust in (False, True):
        (tmp_path / str(trust)).mkdir()
        config = _config(tmp_path / str(trust))
        config.auth.trust_forwarded = trust
        app = FastAPI()
        register_routes(app, config, lambda: [], lambda: [])
        client = TestClient(app)
        codes = [
            client.get("/audit", headers={"Authorization": "Bearer bad",
                                          "X-Forwarded-For": f"9.9.9.{i}"}).status_code
            for i in range(25)
        ]  # fmt: skip
        # a changing header cannot dodge the lock unless we are told to believe it
        assert (429 in codes) is (not trust)


# ---- 6 minor ---------------------------------------------------------------------------------


def test_6_json_answers_say_no_store_and_nosniff(api_client):
    for r in (
        api_client.get("/audit", headers=ADMIN),
        api_client.get("/audit"),
        api_client.get("/healthz"),
    ):
        if r.headers["content-type"].startswith("application/json"):
            assert r.headers["cache-control"] == "no-store"
            assert r.headers["x-content-type-options"] == "nosniff"


def test_6_login_comes_before_body_checks(api_client):
    r = api_client.post("/check/action", json={"nonsense": 1})
    assert r.status_code in (401, 403)
    r = api_client.post("/check/action", json={"nonsense": 1}, headers={"Authorization": "Bearer x"})
    assert r.status_code == 401
    r = api_client.post("/check/action", json={"nonsense": 1}, headers=ADMIN)
    assert r.status_code == 422  # a real login still sees the field error


def test_6_a_repeated_key_in_the_arguments_is_blocked(api_client):
    raw = '{"tool":"search_docs","args":{"q":"a","q":"b"}}'
    h = {**ADMIN, "Content-Type": "application/json"}
    r = api_client.post("/check/action", content=raw, headers=h)
    d = r.json()
    assert r.status_code == 200 and d["allowed"] is False and d["rule"] == "duplicate_key"
    ok = api_client.post("/check/action", content='{"tool":"search_docs","args":{"q":"a"}}', headers=h)
    assert ok.json()["allowed"] is True
    nested = '{"tool":"search_docs","args":{"a":{"x":1,"x":2}}}'
    assert api_client.post("/check/action", content=nested, headers=h).json()["rule"] == "duplicate_key"
    assert json.loads(raw)["args"]["q"] == "b"  # the parser would have kept the last one


def test_6_website_loads_nothing_from_google_fonts():
    from pathlib import Path

    site = Path(__file__).parent.parent / "website"
    for path in list(site.rglob("*.html")) + list(site.rglob("*.css")) + list(site.rglob("*.js")):
        text = path.read_text(errors="ignore")
        assert "fonts.googleapis.com" not in text and "fonts.gstatic.com" not in text, path
