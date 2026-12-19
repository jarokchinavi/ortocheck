"""UX fixes, round 3 part B (Owner, Dec 8): "Trusted payees" and "Trusted websites" in the menu
(R3-2), the smaller fixes (R3-6) and the first-time / error flows (R3-7). Wording and layout
only: the PIN, the code and the 24 hour wait are not touched. Made-up data only."""

import re
import time

from orto_api.app import approvals_page
from orto_api.app.dashboard import COOKIE, NEXT_COOKIE, wait_words
from tests.dashboard_kit import (
    EMAIL, PASSWORD, backup_codes_of, code_now, csrf, form, login, make_app, page_csrf, setup,
)
from tests.test_phone_login import PIN
from tests.test_pin_choices import (
    MONEY, code, confirm, lower_first, money_page, start, wait_for_close, yes_page,
)
from tests.test_ux_round2 import logged_in

JARGON = ("IBAN", "keyed", "only my links", "only my payees", "scrambled")


def nav_of(html):
    return html[html.index('<nav aria-label="Menu">'):html.index("</nav>")]


def no_sideways_scroll(client, paths):
    for path in paths:
        page = client.get(path).text
        assert 'name="viewport" content="width=device-width,initial-scale=1' in page, path
        assert not re.search(r"width:\s*\d{4,}px|min-width:\s*(39[1-9]|[4-9]\d\d|\d{4,})px", page), path


# ---- R3-2 -----------------------------------------------------------------------------------


def test_menu_has_trusted_payees_and_websites_and_they_are_plain(tmp_path):
    client = logged_in(tmp_path)
    nav = nav_of(client.get("/dashboard/").text)
    assert 'href="/dashboard/websites">Trusted websites<' in nav
    assert 'href="/dashboard/payees">Trusted payees<' in nav
    for path, title, other in (("websites", "Trusted websites", "Trusted payees"),
                               ("payees", "Trusted payees", "Trusted websites")):
        page = client.get("/dashboard/" + path).text
        assert f"<h1>{title}</h1>" in page
        assert re.search(rf'<a class="on"[^>]*href="/dashboard/{path}">{title}<', nav_of(page))
        text = re.sub(r"<[^>]+>", " ", page)
        assert not any(word in text for word in JARGON), path
        # the list first, the form second, the help folded away at the end
        assert page.index(f"<h2>{title}</h2>") < page.index("<form method=\"post\" action=\"/dashboard/" + path)
        assert page.index("<form method=\"post\" action=\"/dashboard/" + path) < page.index("How this works")
        assert '<details class="help"><summary>How this works</summary>' in page
        assert other not in page.split("</nav>")[1]
    assistants = client.get("/dashboard/assistants").text
    assert 'href="/dashboard/websites">Trusted websites<' in assistants.split("</nav>")[1]
    assert "only my" not in assistants.split("</nav>")[1]
    no_sideways_scroll(client, ["/dashboard/websites", "/dashboard/payees"])


# ---- R3-6 -----------------------------------------------------------------------------------


def test_theme_is_not_in_the_top_bar_only_in_settings_and_the_phone_menu(tmp_path):
    client = logged_in(tmp_path)
    page = client.get("/dashboard/").text
    top = page[page.index('<div class="top">'):page.index("<nav")]
    assert "themebtn" not in top and "Settings" in top and "Log out" in top
    nav = nav_of(page)
    assert "Settings" in nav and "Log out" in nav and "Theme: <b>Dark</b>" in nav
    settings = client.get("/dashboard/settings").text
    assert "<h2>Theme</h2>" in settings and 'class="themeset"' in settings


def test_add_assistant_cards_are_one_line_with_details_and_trial_in_one_line(tmp_path):
    client = logged_in(tmp_path)
    page = client.get("/dashboard/assistants/add").text
    assert page.count("<summary>Details</summary>") == 3
    assert page.count("Use this one") == 3
    assert "trial" not in page.lower() and "The rules apply from the first day." in page
    assert "Back to Assistants &amp; rules" in page
    no_sideways_scroll(client, ["/dashboard/assistants/add"])


def test_checks_are_grouped_on_then_available(tmp_path):
    client = logged_in(tmp_path)
    assert "Choose which products are on" in client.get("/dashboard/assistants").text
    checks = client.get("/dashboard/products").text
    assert "<h3>Always on</h3>" in checks and "<h3>Products you can switch</h3>" in checks
    assert checks.index("Always on") < checks.index("Products you can switch")
    soon = checks.index("<h3>Coming soon</h3>")
    assert checks.index("Products you can switch") < soon
    assert "Money limits" in checks[:soon] and "Message checks" in checks[soon:] and "Prompt injection" not in checks


def test_phone_pages_get_a_back_link_and_a_shorter_map_intro(tmp_path):
    client = logged_in(tmp_path)
    css = client.get("/dashboard/style.css").text
    assert ".backlink{display:none" in css and ".backlink{display:block}.cm-more{display:none}" in css
    for path in ("/dashboard/assistants/shop-bot/money", "/dashboard/assistants/shop-bot/settings",
                 "/dashboard/assistants/shop-bot/changes", "/dashboard/assistants/add"):
        assert 'class="backlink"' in client.get(path).text, path
    assert 'class="cm-more"' in client.get("/dashboard/").text
    assert 'class="backlink"' not in client.get("/dashboard/logbook").text
    no_sideways_scroll(client, ["/dashboard/assistants", "/dashboard/assistants/shop-bot/changes"])


# ---- R3-7: setup ----------------------------------------------------------------------------


def test_setup_is_two_steps_and_backup_codes_need_a_tick(tmp_path):
    client = make_app(tmp_path)
    form(client, "/dashboard/setup", setup_code=client.app.state.accounts.new_setup_code(),
         email=EMAIL, password=PASSWORD, password2=PASSWORD)
    page = client.get("/dashboard/setup/two-step").text
    assert "Step 1" in page and "Step 2" in page and ">Open in authenticator app<" in page
    assert 'href="otpauth://totp/' in page
    assert "Save this key now. It stays on this page" in page
    secret = re.search(r'<p class="code big">([A-Z2-7 ]+)</p>', page).group(1).replace(" ", "")
    assert page.index("Step 1") < page.index(secret[:4]) < page.index("Step 2")
    sent = form(client, "/dashboard/setup/two-step", csrf=csrf(page), code=code_now(client, secret))
    assert sent.status_code == 303 and sent.headers["location"] == "/dashboard/backup-codes"
    done = client.get("/dashboard/backup-codes")
    assert "Your backup codes" in done.text and len(backup_codes_of(done.text)) == 10
    # a reload does not lose the codes; they go only when Continue is pressed
    again = client.get("/dashboard/backup-codes")
    assert backup_codes_of(again.text) == backup_codes_of(done.text)
    assert 'href="/dashboard/backup-codes/done"' in done.text
    gone = client.get("/dashboard/backup-codes/done", follow_redirects=False)
    assert gone.status_code == 303 and gone.headers["location"] == "/dashboard"
    assert client.get("/dashboard/backup-codes", follow_redirects=False).status_code == 303
    assert 'id="f_saved" class="savedtick" type="checkbox"' in done.text
    assert "I saved my backup codes" in done.text and "Continue" in done.text
    css = client.get("/dashboard/style.css").text
    assert ".savedtick:checked ~ .nextlink{opacity:1;pointer-events:auto}" in css
    assert "<script" not in done.text and "<script" not in page
    for text in (page, done.text):
        assert not re.search(r"width:\s*\d{4,}px", text)


# ---- R3-7: messages -------------------------------------------------------------------------


def saved_text(client, done="saved"):
    html = client.get(MONEY + "?done=" + done).text
    return re.search(r'<p class="msg ok" role="status">(.*?)</p>', html).group(1)


def test_saved_says_lower_raise_or_mixed_and_until_when(tmp_path):
    client = start(tmp_path)
    lower_first(client)  # 50 -> 20 each time: lower
    assert saved_text(client) == "Saved. The lower limits apply now."
    assert "wait until" not in client.get(MONEY + "?done=saved").text
    token, page = money_page(client, **{"free_each:refund": "40"})  # 20 -> 40: a raise
    r = confirm(client, token, page, pin=PIN, code=code(client))
    text = saved_text(client)
    assert r.headers["location"] == MONEY + "?done=saved"
    assert "The higher limits wait until " in text and " UTC (active in 24 hours)." in text
    assert "You can cancel until then." in text and "lower limits" not in text
    token, page = money_page(client, **{"free_each:refund": "45", "free_day:refund": "100"})
    r = confirm(client, token, page, pin=PIN, code=code(client))
    text = saved_text(client)
    assert text.startswith("Saved. The lower limits apply now. The higher limits wait until ")
    assert saved_text(client).startswith("Saved.")  # shown from the stored kind only once
    assert "lower limits" not in saved_text(client)
    no_sideways_scroll(client, [MONEY + "?done=saved"])


def test_a_yes_that_came_too_late_names_the_item_and_says_it_was_blocked(tmp_path):
    client = start(tmp_path)
    aid = wait_for_close(client)
    token, page = yes_page(client, aid)
    client.app.state.approvals.clock = lambda: time.time() + 4000  # nobody answered in time
    r = confirm(client, token, page, pin=PIN)
    assert r.headers["location"] == "/dashboard/waiting?done=late"
    html = client.get(r.headers["location"]).text
    text = re.search(r'<p class="msg bad" role="status">(.*?)</p>', html).group(1)
    assert "Too late" in text and "shop-bot" in text and "close_account" in text.replace("&quot;", "")
    assert "was not answered in time, so it was blocked" in text
    assert "That choice was already made" not in html
    no_sideways_scroll(client, ["/dashboard/waiting"])


def test_login_ended_in_a_form_says_nothing_changed_and_comes_back_to_the_page(tmp_path):
    client = make_app(tmp_path)
    secret, _codes = setup(client)
    token = page_csrf(client, MONEY)
    client.clock.tick(8 * 3600 + 1)  # the login ended while the form was open
    r = form(client, MONEY, csrf=token, currency="EUR", **{"free_each:refund": "20"},
             headers={"Referer": "http://testserver" + MONEY})  # fmt: skip
    assert r.status_code == 403
    assert "so nothing was changed" in r.text and "come back to this page" in r.text
    assert client.cookies.get(NEXT_COOKIE).strip('"') == MONEY
    client.cookies.delete(COOKIE, path="/dashboard")
    done = login(client, secret)
    assert done.status_code == 303 and done.headers["location"] == MONEY
    assert NEXT_COOKIE not in {c.name for c in client.cookies.jar}  # used once
    again = login(client, secret)
    assert again.headers["location"] == "/dashboard"


def test_a_page_that_is_not_ours_is_never_a_place_to_come_back_to(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    client.clock.tick(8 * 3600 + 1)
    r = form(client, MONEY, csrf="x", headers={"Referer": "https://evil.test//dashboard/x"})
    assert r.status_code == 403 and NEXT_COOKIE not in {c.name for c in client.cookies.jar}


def test_lockout_says_how_long_to_wait(tmp_path):
    assert wait_words(1) == "1 second" and wait_words(16) == "16 seconds"
    assert wait_words(60) == "1 minute" and wait_words(61) == "2 minutes"
    client = make_app(tmp_path)
    secret, _codes = setup(client)
    last = None
    for _ in range(9):
        last = form(client, "/dashboard/login", email=EMAIL, password="wrong wrong wrong")
        if last.status_code == 429:
            break
    assert last.status_code == 429
    msg = re.search(r'<p class="msg bad" role="status">(.*?)</p>', last.text).group(1)
    assert re.fullmatch(r"Too many wrong tries\. Please wait \d+ seconds? and try again\. "
                        r"Nothing was changed\.", msg), msg
    # a login that is already in: the same words after a redirect with ?done=wait
    (tmp_path / "two").mkdir()
    client2 = logged_in(tmp_path / "two")
    sid = client2.cookies.get(COOKIE)
    bucket = client2.app.state.accounts.login_bucket(sid)
    while client2.app.state.accounts.try_start(bucket):
        pass
    page = client2.get("/dashboard/assistants?done=wait").text
    assert re.search(r"Please wait \d+ seconds? and try again", page)
    assert "a few minutes" not in page


# ---- R3-7: the old /approvals page ----------------------------------------------------------


def test_old_approvals_page_looks_like_the_dashboard_and_links_to_the_changes_map(tmp_path):
    item = {"approval_id": "ap_1", "summary": "Close account 9", "tool": "close_account",
            "helper_id": "shop-bot", "seconds_left": 600}  # fmt: skip
    html = approvals_page.render_list([item], "tok")
    assert "--grad:linear-gradient" in html and "backdrop-filter" in html and "<svg" in html
    assert 'href="/dashboard/#waiting"' in html and 'href="/dashboard/"' in html
    assert ">Changes map<" in html and "waiting items now live there" in html
    assert "Ort<b>o</b>" not in html
    assert 'name="viewport" content="width=device-width,initial-scale=1' in html
    assert not re.search(r"width:\s*\d{4,}px|min-width:\s*(39[1-9]|[4-9]\d\d|\d{4,})px", html)
    assert "overflow-wrap:anywhere" in html
    for other in (approvals_page.render_login(), approvals_page.render_moved()):
        assert "<svg" in other and "--grad:linear-gradient" in other
