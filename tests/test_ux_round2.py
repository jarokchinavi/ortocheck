"""UX fixes, round 2 (Owner, Dec 8): waiting items first on the Overview, a count on the
"Waiting for you" tab, the Logbook hides System rows by default, plain card titles, and the
Money page shows "Saved" and the waiting raise together. Made-up data only."""

from orto_api.app.dashboard import render_logbook

from tests.dashboard_kit import ME, make_app, setup
from tests.test_phone_login import PIN
from tests.test_pin_choices import MONEY, code, confirm, lower_first, money_page, start


def refund(client, amount="90"):
    d = client.post("/check/action", headers=ME, json={"helper_id": "shop-bot",
                    "tool": "issue_refund", "args": {"amount": amount, "currency": "EUR"}}).json()  # fmt: skip
    assert d["state"] == "waiting"
    return d


def logged_in(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    return client


def test_overview_shows_waiting_items_before_the_number_cards(tmp_path):
    client = logged_in(tmp_path)
    refund(client)
    html = client.get("/dashboard").text
    assert "Refund 90.00 EUR" in html and "no answer = No" in html
    assert html.index("Waiting for you (1)") < html.index("Refund 90.00 EUR")


def test_waiting_tab_shows_a_count(tmp_path):
    client = logged_in(tmp_path)
    assert "hbadge" not in client.get("/dashboard").text
    refund(client)
    refund(client, "70")
    html = client.get("/dashboard/logbook").text
    assert 'href="/dashboard/#waiting"' in html and ">2<" in html


def test_waiting_card_title_is_plain_and_sorted(tmp_path):
    client = logged_in(tmp_path)
    refund(client)
    client.post("/check/action", headers=ME, json={"helper_id": "shop-bot",
                "tool": "close_account", "args": {"account": "acc-9"}})  # fmt: skip
    html = client.get("/dashboard/waiting").text
    assert 'class="ttl">Refund 90.00 EUR<' in html
    assert 'class="ttl">Close account<' in html
    assert "issue_refund" not in html and "close_account" not in html
    assert "no answer = No" in html


def rows(*checks):
    return [{"ts": "2026-12-08T10:00:00.000000Z", "check": c, "allowed": True, "seq": i,
             "rule": "x", "subject": "s", "reason": f"why-{c}"} for i, c in enumerate(checks)]  # fmt: skip


def test_logbook_hides_system_rows_unless_asked():
    records = rows("store", "tool_allowed")
    page = render_logbook("t", records, "all")
    assert "why-tool_allowed" in page and "why-store" not in page
    assert "Show system notes" in page and "show=all&amp;system=1" not in page
    page = render_logbook("t", records, "all", system=True)
    assert "why-store" in page and "Hide system notes" in page


def test_logbook_route_has_the_toggle_link(tmp_path):
    client = logged_in(tmp_path)
    assert "system=1" in client.get("/dashboard/logbook").text
    assert "Hide system notes" in client.get("/dashboard/logbook?system=1").text


def test_money_page_shows_saved_and_the_waiting_raise_together(tmp_path):
    client = start(tmp_path)
    lower_first(client)
    token, page = money_page(client, **{"free_each:refund": "40"})
    r = confirm(client, token, page, pin=PIN, code=code(client))
    html = client.get(r.headers["location"]).text
    assert "Saved." in html and "Raise waiting" in html
    assert html.index("Raise waiting") < html.index("Save limits")
    assert "How this works" in html and "Cancel this raise" in html
    assert MONEY.endswith("/money")


def test_phone_side_menu_markup_has_every_item_and_no_script(tmp_path):
    client = logged_in(tmp_path)
    refund(client)
    html = client.get("/dashboard").text
    nav = html[html.index('<nav aria-label="Menu">'):html.index("</nav>")]
    for word in ("Assistants &amp; rules", "Changes map", "Logbook",
                 "Reports", "Settings", "Log out", "Theme: <b>Dark</b>"):
        assert word in nav
    assert "Overview" not in nav  # merged into the Changes map (the home page)
    assert 'href="/dashboard/">Changes map<' in nav
    assert "drawer-head" not in html
    css = client.get("/dashboard/style.css").text
    assert "left:-9999px!important" in css and "min-height:0!important" in css
    assert "translateY(-12px)" in css and "backdrop-filter:blur(22px)" in css
    # the panel hangs from the top bar itself (no fixed offset), body does not scroll under it
    assert "top:68px" not in css and "position:absolute;left:0;right:0;top:100%" in css
    assert "</nav></header>" in html
    assert "max-height:calc(100dvh - 68px - env(safe-area-inset-top,0px))" in css
    assert "padding-top:calc(10px + env(safe-area-inset-top,0px))" in css
    assert "overflow:hidden}" not in css.split(".menu-toggle:checked ~ .shell")[1].split("nav a{")[0]
    assert "body:has(.menu-toggle:checked)" not in css  # no scroll-lock toggle: no page jump
    assert "visibility 0s linear .22s" in css and "touch-action:none" in css
    assert "prefers-reduced-motion:reduce" in css
    assert "Waiting for you" not in nav and 'class="badge"' not in nav
    assert 'type="checkbox" id="menu"' in html and 'for="menu"' in html
    assert 'aria-label="Open menu"' in html and 'class="menu-scrim"' in html
    assert 'class="hbadge" href="/dashboard/#waiting"' in html
    theme = nav[nav.index('action="/dashboard/theme"'):]
    assert 'name="csrf" value="' in theme.split("</form>")[0]
    assert "<script" not in html


def test_home_is_the_changes_map_with_waiting_items_first(tmp_path):
    client = logged_in(tmp_path)
    refund(client)
    html = client.get("/dashboard/").text
    assert "<h1>Changes map</h1>" in html and "Overview" not in html
    assert 'id="waiting" open' in html and "Waiting for you (1)" in html
    assert html.split('class="cm-grid"')[1].lstrip('>').startswith('<details class="cm-part lit wait" id="waiting"')
    assert "Waiting now: 1" in html and 'href="/dashboard/waiting"' in html
    assert "waitcard" in html and "<h2>Waiting for you" not in html and 'class="tiles"' not in html
