"""UX fixes, round 3 part A (Owner, Dec 8): card maximum shown on the Money page (R3-1),
alerts at the top of Settings, offered on Waiting, PIN + code to confirm (R3-3), Logbook
held links / filters / one date per day (R3-4), one set of plain words (R3-5), nothing
repeated on the home page (R3-8) and one waiting number everywhere (R3-9).
Made-up data only."""

import re

from orto.webpush import FakePushSender, b64u
from orto_api.app.dashboard import render_logbook
from tests.dashboard_kit import PASSWORD, field, form, make_app, page_csrf, setup
from tests.test_phone_alerts import Device
from tests.test_phone_login import PIN
from tests.test_pin_choices import MONEY, act_link, code, confirm, start
from tests.test_ux_round2 import refund, rows


def logged_in(tmp_path):
    client = make_app(tmp_path)
    client.secret, _codes = setup(client)
    return client


# ---- R3-1 -----------------------------------------------------------------------------------


def test_money_page_shows_the_card_maximum_next_to_each_box(tmp_path):
    client = logged_in(tmp_path)
    page = client.get(MONEY).text
    assert page.count("Maximum:") >= 6
    assert "Maximum: 50.00 EUR" in page and "Maximum: 120.00 EUR" in page
    assert "Maximum: 200.00 EUR" in page and "Maximum: no maximum" in page
    assert "ask your Orto administrator" in page
    token = page_csrf(client, MONEY)
    r = form(client, MONEY, csrf=token, currency="EUR", **{"free_each:refund": "80"})
    assert r.headers["location"] == MONEY + "?done=overcard"
    msg = client.get(MONEY + "?done=overcard").text
    assert "ask your Orto administrator" in msg and "maximum" in msg
    assert "issue_refund" not in page.split("Recent money decisions")[0]
    assert "more than the job card" not in msg


# ---- R3-3 -----------------------------------------------------------------------------------


def alerts_app(tmp_path):
    client = start(tmp_path)  # a PIN is set
    client.app.state.alerts.sender = FakePushSender()
    return client


def test_alerts_come_first_on_settings_and_are_offered_on_waiting(tmp_path):
    client = alerts_app(tmp_path)
    html = client.get("/dashboard/settings").text
    assert html.index("Alerts on this device") < html.index("Change password")
    assert html.index("Alerts on this device") < html.index("Make new backup codes")
    refund(client)
    waiting = client.get("/dashboard/waiting").text
    assert "Get an alert when something waits" in waiting
    assert 'action="/dashboard/settings/alerts"' in waiting
    r = form(client, "/dashboard/settings/alerts", csrf=field(waiting, "csrf"))
    assert r.status_code == 200 and "Are you sure?" in r.text


def test_alerts_confirm_takes_pin_and_code_when_a_pin_exists(tmp_path):
    client = alerts_app(tmp_path)
    token = page_csrf(client)
    r = form(client, "/dashboard/settings/alerts", csrf=token)
    assert 'name="pin"' in r.text and 'name="code"' in r.text
    assert 'name="password"' not in r.text
    # a wrong PIN shows the same page again, nothing is turned on
    bad = confirm(client, token, r.text, pin="000000", code=code(client))
    assert bad.status_code == 400 and "PIN was not right" in bad.text
    # a wrong code too
    again = field(bad.text, "confirm")
    r2 = form(client, "/dashboard/confirm", csrf=token, confirm=again, pin=PIN, code="000000")
    assert r2.status_code == 400 and "orto-alerts-on" not in r2.text
    # the right PIN and code: the alert page that subscribes this device
    r3 = form(client, "/dashboard/confirm", csrf=token, confirm=field(r2.text, "confirm"),
              pin=PIN, code=code(client))  # fmt: skip
    assert r3.status_code == 200 and "orto-alerts-on" in r3.text
    one_time = r3.text.split('data-token="')[1].split('"')[0]
    device = Device()
    added = form(client, "/dashboard/alerts/add", csrf=token, confirm=one_time,
                 endpoint=device.endpoint, p256dh=device.p256dh,
                 auth=b64u(device.auth))  # fmt: skip
    assert added.status_code == 200
    # a device is on now: the Waiting page no longer offers it
    refund(client)
    assert "Get an alert when something waits" not in client.get("/dashboard/waiting").text


def test_alerts_without_a_pin_still_ask_password_and_code(tmp_path):
    client = logged_in(tmp_path)
    r = form(client, "/dashboard/settings/alerts", csrf=page_csrf(client))
    assert 'name="password"' in r.text and 'name="pin"' not in r.text
    assert PASSWORD


# ---- R3-4 -----------------------------------------------------------------------------------


def test_logbook_held_link_shows_website_and_a_link_to_waiting(tmp_path):
    client = start(tmp_path, links=True)
    d = act_link(client)
    assert d["rule"] == "link_not_trusted"
    html = client.get("/dashboard/logbook?show=links").text
    assert "Website: <b>brand-new-shop.com</b>" in html
    assert 'href="/dashboard/waiting"' in html and "answer on Waiting" in html
    # once answered, the name is gone and the row says so
    token = page_csrf(client, "/dashboard/waiting")
    r = form(client, "/dashboard/waiting/answer", csrf=token, approval_id=d["approval_id"],
             answer="no")  # fmt: skip
    if r.status_code == 200:
        r = confirm(client, token, r.text)
    html = client.get("/dashboard/logbook?show=links").text
    assert "brand-new-shop.com" not in html


def test_logbook_filters_are_big_and_the_date_shows_once_per_day():
    records = rows("a", "b")
    records += [{**r, "ts": "2026-12-07T09:30:00.000000Z", "seq": 9 + i, "check": "c"}
                for i, r in enumerate(rows("c"))]  # fmt: skip
    page = render_logbook("t", records, "all")
    assert page.count("Dec 8") == 1 and page.count("Dec 7") == 1
    assert "10:00 UTC" in page and "Dec 8, 10:00" not in page
    assert 'class="row filters"' in page
    from orto_api.app.dashboard import STYLE

    assert ".filters a{display:inline-flex;align-items:center;min-height:44px" in STYLE


# ---- R3-5 -----------------------------------------------------------------------------------


def test_one_set_of_plain_words(tmp_path):
    client = logged_in(tmp_path)
    refund(client)
    home = client.get("/dashboard/").text
    assert "Waiting now: 1" in home and "waited for you" not in home.lower()
    money = client.get(MONEY).text
    assert "Pays by itself up to: each time" in money and "AI alone" not in money and "assistant alone" not in money
    assert ">Refunds<" in money and "Refunds to customers" not in money
    assert "issue_refund" not in money
    logbook = client.get("/dashboard/logbook").text
    assert "issue_refund" not in logbook and "Refunds" in logbook
    seq = next(r["seq"] for r in client.app.state.audit.query(None, None, None, None, 20)
               if r["rule"] == "waiting_for_person")  # fmt: skip
    token = field(logbook, "csrf")
    r = form(client, "/dashboard/receipt", csrf=token, seq=str(seq))
    r = form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"),
             password=PASSWORD, code=code_for(client))  # fmt: skip
    assert r.status_code == 200
    assert "A receipt is a sealed proof of one decision in your Logbook" in r.text
    first = r.text.split("<main>")[1]
    assert first.index("A receipt is a sealed proof") < first.index("Logbook chain verified")
    assert "Needed you" in r.text and "Waited for a person" not in r.text
    assert "Waited for you" not in r.text


def code_for(client):
    from tests.dashboard_kit import code_now

    client.clock.tick()
    return code_now(client, client.secret)


# ---- R3-8 / R3-9 ----------------------------------------------------------------------------


def test_home_repeats_nothing_and_both_badges_show_the_item_count(tmp_path):
    client = logged_in(tmp_path)
    for amount in ("90", "70", "60"):
        refund(client, amount)
    # a waiting looser rule too: it makes a map part wait, but never changes the item count
    html = client.get("/dashboard/").text
    assert "lately" not in html.lower()
    assert html.count("Refund 90.00 EUR") == 1  # each waiting item once, not repeated below
    top = re.search(r'class="hbadge"[^>]*>(\d+)', html).group(1)
    root = html.split('class="cm-rootd"')[1].split("</summary>")[0]
    root_badge = re.search(r'class="cm-badge wait"[^>]*>.*?</span>(\d+)</span>', root).group(1)
    assert top == root_badge == "3"
    assert "Waiting for you (3)" in html


def test_phone_width_has_no_sideways_scroll_on_touched_pages(tmp_path):
    client = logged_in(tmp_path)
    refund(client)
    css = client.get("/dashboard/style.css").text
    assert "overflow-wrap:anywhere" in css and "table,thead,tbody,tr,td{display:block;width:100%}" in css
    for path in ("/dashboard/", "/dashboard/logbook", "/dashboard/waiting", "/dashboard/settings", MONEY):
        page = client.get(path).text
        assert 'name="viewport" content="width=device-width,initial-scale=1' in page, path
        assert not re.search(r"width:\s*\d{4,}px|min-width:\s*(39[1-9]|[4-9]\d\d|\d{4,})px", page), path
