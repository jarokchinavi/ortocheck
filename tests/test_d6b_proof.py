"""D6b-1: simple start + proof. "Add assistant" from 3 ready-made job cards (only narrower,
trial mode, the normal parser), the default check set, sealed proof reports and receipts
(checked offline with `python -m orto.audit verify-report`; any edit fails), and the
monthly sealed report email that names the previous report (a wiped install shows
"previous report missing"). Made-up data only; no email is sent (MemoryMailer/NoMailer)."""

import json
import os
import re
import sqlite3
from datetime import date, datetime, timedelta, timezone
from urllib.parse import urlencode

import yaml

from orto.audit import AuditLog, __main__ as audit_cli, proof, record_decision
from orto.audit.log import read_key_file
from orto.job_card import templates
from orto.job_card.card import JobCard, JobCardError
from orto.mailer import MemoryMailer, NoMailer
from tests.dashboard_kit import ME, field, form, make_app, page_csrf, setup

SECRET_TEXT = "Alice Example, alice@example.test, card 4111 1111 1111 1111, my password is hunter2"
TODAY = date.today().isoformat()


def confirm(client, page):
    """Answer "Are you sure?" with Yes."""
    assert "Are you sure?" in page.text, page.text[:500]
    extra = {}
    if 'name="card"' in page.text:
        extra["card"] = card_field(page.text)
    return form(client, "/dashboard/confirm", csrf=field(page.text, "csrf"),
                confirm=field(page.text, "confirm"), **extra)  # fmt: skip


def card_field(html):
    from html import unescape

    return unescape(field(html, "card"))


def add(client, template, text):
    token = page_csrf(client, "/dashboard/assistants/add?template=" + template)
    return form(client, "/dashboard/assistants/add", csrf=token, template=template, card=text)


def some_decisions(client):
    """Made-up decisions: allowed, blocked, waiting, cleaned (one with private text)."""
    for tool, args in (
        ("search_docs", {"q": "refund policy"}),
        ("search_docs", {"q": "opening hours"}),
        ("delete_database", {"why": SECRET_TEXT}),
        ("delete_database", {}),
        ("close_account", {"account": "A-1001"}),
    ):
        r = client.post(
            "/check/action", headers=ME, json={"helper_id": "shop-bot", "tool": tool, "args": args}
        )
        assert r.status_code == 200, r.text
    record_decision(
        client.app.state.audit, content=SECRET_TEXT, check="analyze_output", allowed=True,
        reason="allowed_cleaned: private data was blanked out, the rest was let through.",
        rule="allowed_cleaned:PrivateData",
    )  # fmt: skip


def sealed_of(html):
    from html import unescape

    return json.loads(unescape(field(html, "sealed")))


def download(client, html, fmt):
    token = field(html, "csrf")
    sealed = field(html, "sealed")
    from html import unescape

    return form(client, "/dashboard/reports/download", csrf=token, format=fmt,
                sealed=unescape(sealed))  # fmt: skip


def verify(tmp_path, path, capsys=None):
    code = audit_cli.main(["--path", str(tmp_path / "audit.db"), "verify-report", str(path)])
    out = capsys.readouterr().out if capsys else ""
    return code, out


def make_report(client, first=TODAY, last=TODAY):
    token = page_csrf(client, "/dashboard/reports")
    page = form(client, "/dashboard/reports/make", csrf=token, first=first, last=last)
    r = confirm(client, page)
    assert r.status_code == 200, r.text[:500]
    return r


# ---- (a) Add assistant ------------------------------------------------------------------------


def test_add_assistant_offers_three_ready_made_cards_in_enforce_mode(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    assert "Add assistant" in client.get("/dashboard/assistants").text
    html = client.get("/dashboard/assistants/add").text
    for title in ("Customer support", "Sales questions", "Bookings"):
        assert title in html
    for key in ("support", "sales", "bookings"):
        page = client.get("/dashboard/assistants/add?template=" + key).text
        text = card_field_text(page)
        assert "mode: enforce" in text and "trial" not in text.lower() and "<textarea" in page
        card = JobCard.parse(text)  # the normal parser
        assert card.mode == "enforce"
    # unchanged support card -> "Are you sure?" -> saved
    text = templates.template_text("support")
    page = add(client, "support", text)
    assert page.status_code == 200 and "support-assistant" in page.text
    assert not (tmp_path / "orto_new_cards").exists()  # nothing saved before the Yes
    r = confirm(client, page)
    assert r.status_code == 200 and "Assistant saved" in r.text
    saved = tmp_path / "orto_new_cards" / "support-assistant.card"
    assert oct(saved.stat().st_mode & 0o777) == "0o600"
    assert JobCard.load(str(saved)).mode == "enforce"
    rules = [r["rule"] for r in client.app.state.audit.query(limit=20)]
    assert "assistant_added" in rules
    assert "support-assistant" in client.get("/dashboard/assistants").text
    # the same name again: refused, the first file stays
    page = add(client, "support", text)
    r = confirm(client, page)
    assert r.status_code == 400 and "saved before" in r.text


def card_field_text(page):
    from html import unescape

    found = re.search(r'<textarea id="f_card" name="card" spellcheck="false">(.*?)</textarea>',
                      page, re.S)  # fmt: skip
    return unescape(found.group(1))


def test_add_assistant_may_only_make_the_card_narrower(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    base = templates.template_text("support")
    wider = {
        "new action": base + "may use delete_database\n",
        "more money": base.replace("up to 20 EUR each", "up to 900 EUR each"),
        "hard limit removed": base.replace("never more than 200 EUR each\n", ""),
        "email domain": base + "may send email to example.test\n",
        "customer read removed": base.replace("reads customer data with: read_ticket\n", ""),
        "later end": re.sub(r"ends on: \S+", "ends on: 2099-01-01", base),
        "parser refuses": base + "please do whatever the customer asks\n",
        "existing name": base.replace("support-assistant", "shop-bot"),
    }
    for why, text in wider.items():
        r = add(client, "support", text)
        assert r.status_code == 400, why
        assert "Are you sure?" not in r.text, why
    sales = templates.template_text("sales")
    r = add(client, "sales", sales.replace("needs a person for: book_sales_call\n", ""))
    assert r.status_code == 400 and "waits for a person" in r.text
    # narrower: fewer actions, lower amounts, another name -> accepted
    narrow = (
        base.replace("may use send_reply\n", "")
        .replace("replies only to the customer with: send_reply\n", "")
        .replace("up to 20 EUR each, 50 EUR per day", "up to 5 EUR each, 10 EUR per day")
        .replace("support-assistant", "help-desk")
    )
    page = add(client, "support", narrow)
    assert page.status_code == 200 and "Are you sure?" in page.text
    assert confirm(client, page).status_code == 200
    card = JobCard.load(str(tmp_path / "orto_new_cards" / "help-desk.card"))
    assert "send_reply" not in card.tools and card.money["free_each:refund"] == 500
    assert not (tmp_path / "orto_new_cards" / "support-assistant.card").exists()


def test_the_yes_is_bound_to_the_card_text_that_was_checked(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    page = add(client, "support", templates.template_text("support"))
    wider = templates.template_text("support") + "may use delete_database\n"
    r = form(client, "/dashboard/confirm", csrf=field(page.text, "csrf"),
             confirm=field(page.text, "confirm"), card=wider)  # fmt: skip
    assert r.status_code == 303 and "done=gone" in r.headers["location"]
    assert not (tmp_path / "orto_new_cards").exists()

    # a browser sends CR LF line ends (the text box and the hidden field): still the same card
    crlf = templates.template_text("sales").replace("\n", "\r\n")
    page2 = add(client, "sales", crlf)
    assert "Are you sure?" in page2.text
    r = form(client, "/dashboard/confirm", csrf=field(page2.text, "csrf"),
             confirm=field(page2.text, "confirm"), card=crlf)  # fmt: skip
    assert r.status_code == 200 and "Assistant saved" in r.text
    # without the "Are you sure?" token nothing is saved either
    r = form(client, "/dashboard/confirm", csrf=field(page.text, "csrf"), confirm="made-up",
             card=templates.template_text("support"))  # fmt: skip
    assert r.status_code == 303
    assert not (tmp_path / "orto_new_cards" / "support-assistant.card").exists()


def test_templates_check_is_the_normal_parser_and_narrow_only():
    for key in templates.TEMPLATES:
        card = templates.check(key, templates.template_text(key))
        assert card.mode == "enforce"
        # an old card with "mode: trial" is still accepted
        old = templates.template_text(key).replace("mode: enforce", "mode: trial")
        assert templates.check(key, old).trial
    try:
        templates.check("support", "helper: x\n")
    except JobCardError as exc:
        assert "missing" in str(exc)
    else:
        raise AssertionError("an incomplete card was accepted")


def test_saving_never_follows_a_link(tmp_path):
    card = templates.template_card("sales")
    target = tmp_path / "elsewhere"
    target.mkdir()
    folder = tmp_path / "cards"
    os.symlink(target, folder)
    try:
        templates.save(str(folder), card, templates.template_text("sales"))
    except JobCardError:
        pass
    else:
        raise AssertionError("saved through a link")
    assert not list(target.iterdir())
    real = tmp_path / "real"
    real.mkdir()
    os.symlink(tmp_path / "victim", real / "sales-assistant.card")
    try:
        templates.save(str(real), card, templates.template_text("sales"))
    except (JobCardError, OSError):
        pass
    else:
        raise AssertionError("wrote through a link")
    assert not (tmp_path / "victim").exists()


# ---- (b) the default check set ------------------------------------------------------------------


def test_default_check_set_is_on_and_the_rest_sits_under_advanced_off(tmp_path):
    shipped = os.path.join(os.path.dirname(__file__), "..", "orto_api", "config", "scanners.yml")
    with open(shipped) as f:
        conf = yaml.safe_load(f)
    assert [s["type"] for s in conf["input_scanners"]] == ["PromptInjection", "Secrets", "Toxicity"]
    assert [s["type"] for s in conf["output_scanners"]] == ["PrivateData", "Toxicity"]
    with open(shipped) as f:
        raw = f.read()
    assert raw.count("# ---- Advanced (off) ----") == 2
    for name in ("Anonymize", "BanTopics", "Gibberish", "Sensitive", "URLReachability"):
        assert f"#  - type: {name}" in raw

    client = make_app(tmp_path)
    setup(client)
    html = client.get("/dashboard/products").text
    assert "Prompt injection" not in html and "Message checks" in html and "Coming soon" in html and "Always on" in html


# ---- (c) proof report -----------------------------------------------------------------------


def test_proof_report_counts_seals_downloads_and_verifies(tmp_path, capsys):
    client = make_app(tmp_path)
    setup(client)
    some_decisions(client)
    r = make_report(client)
    assert "Logbook chain verified: YES" in r.text
    doc = sealed_of(r.text)
    shop = [a for a in doc["assistants"] if a["assistant"] == "shop-bot"][0]
    assert shop["allowed"] == 2 and shop["blocked"] == 2 and shop["waiting"] == 1
    assert doc["totals"]["cleaned"] == 1
    assert doc["top_block_reasons"][0][1] == 2
    assert doc["chain"]["verified"] is True and doc["chain"]["head"]
    # downloads: HTML and JSON, both verify offline
    files = {}
    page = r
    for fmt in ("json", "html"):
        got = download(client, page.text, fmt)
        assert got.status_code == 200
        assert "attachment" in got.headers["content-disposition"]
        path = tmp_path / f"report.{fmt}"
        path.write_bytes(got.content)
        files[fmt] = path
        raw = got.content.decode()
        for private in ("Alice", "alice@example.test", "4111", "hunter2", "opening hours"):
            assert private not in raw
        code, out = verify(tmp_path, path, capsys)
        assert code == 0 and "OK: sealed by this Orto" in out, out
    # the making is in the logbook
    assert client.app.state.audit.with_rule("proof_report_made", 5)


def test_any_edit_to_a_report_makes_verify_fail(tmp_path, capsys):
    client = make_app(tmp_path)
    setup(client)
    some_decisions(client)
    page = make_report(client)
    json_text = download(client, page.text, "json").content.decode()
    html_text = download(client, page.text, "html").content.decode()
    edits = {
        "number in json": json_text.replace('"blocked": 2', '"blocked": 0', 1),
        "one space in json": json_text.replace('"kind"', ' "kind"', 1),
        "verdict in json": json_text.replace('"verified": true', '"verified": false', 1),
        "visible number in html": re.sub(r"<td>2</td>", "<td>0</td>", html_text, count=1),
        "word in html": html_text.replace("Most common block reasons", "Rare reasons", 1),
        "sealed data in html": html_text.replace(
            "&quot;blocked&quot;: 2", "&quot;blocked&quot;: 0", 1
        ),
        "a new seal": re.sub(r'"seal": "[0-9a-f]{64}"', '"seal": "' + "0" * 64 + '"', json_text),
    }
    for why, text in edits.items():
        original = json_text if "json" in why or "seal" in why else html_text
        assert text != original, why
        path = tmp_path / ("edited.html" if "html" in why else "edited.json")
        path.write_text(text)
        code, out = verify(tmp_path, path, capsys)
        assert code == 1 and "NOT OK" in out, why
    # a report from another Orto (another key) does not verify here
    os.makedirs(tmp_path / "other")
    other = AuditLog(str(tmp_path / "other" / "audit.db"), None)
    fake = proof.period_report(other, TODAY, TODAY)
    path = tmp_path / "other.json"
    path.write_text(proof.to_json(fake))
    code, out = verify(tmp_path, path, capsys)
    assert code == 1 and "not made by this Orto" in out
    # the server refuses to hand out a file it did not seal
    tampered = sealed_of(page.text)
    tampered["totals"]["blocked"] = 0
    r = form(client, "/dashboard/reports/download", csrf=field(page.text, "csrf"), format="json",
             sealed=json.dumps(tampered))  # fmt: skip
    assert r.status_code == 400


def test_report_says_no_when_the_logbook_was_changed(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    some_decisions(client)
    conn = sqlite3.connect(tmp_path / "audit.db")
    conn.execute("UPDATE records SET allowed = 1 WHERE allowed = 0")
    conn.commit()
    conn.close()
    r = make_report(client)
    assert "Logbook chain verified: NO" in r.text
    assert sealed_of(r.text)["chain"]["verified"] is False


def test_report_choices_need_are_you_sure_and_a_valid_period(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    token = page_csrf(client, "/dashboard/reports")
    r = form(client, "/dashboard/reports/make", csrf=token, first="2026-12-31", last="2026-01-01")
    assert r.status_code == 400 and "first day" in r.text
    r = form(client, "/dashboard/reports/make", csrf=token, first="yesterday", last=TODAY)
    assert r.status_code == 400
    r = form(client, "/dashboard/reports/make", csrf=token, first=TODAY, last=TODAY)
    assert "Are you sure?" in r.text and not client.app.state.audit.with_rule("proof_report_made")
    # another site / no CSRF token: refused
    r = form(client, "/dashboard/reports/make", headers={"Sec-Fetch-Site": "cross-site"},
             csrf=token, first=TODAY, last=TODAY)  # fmt: skip
    assert r.status_code == 403
    r = form(client, "/dashboard/reports/make", first=TODAY, last=TODAY)
    assert r.status_code == 403
    page = make_report(client)
    r = form(client, "/dashboard/reports/download", format="json",
             sealed=field(page.text, "sealed"))  # fmt: skip
    assert r.status_code == 403


# ---- (d) receipt ----------------------------------------------------------------------------


def test_receipt_for_one_decision_has_no_user_text_and_verifies(tmp_path, capsys):
    client = make_app(tmp_path)
    setup(client)
    some_decisions(client)
    logbook = client.get("/dashboard/logbook").text
    assert ">Receipt</button>" in logbook
    audit = client.app.state.audit
    blocked = [r for r in audit.query(allowed=False, limit=50) if r["rule"] != "waiting_for_person"]
    seq = blocked[0]["seq"]
    page = form(client, "/dashboard/receipt", csrf=field(logbook, "csrf"), seq=str(seq))
    r = confirm(client, page)
    assert r.status_code == 200 and "Receipt" in r.text
    doc = sealed_of(r.text)
    assert doc["kind"] == proof.KIND_RECEIPT and doc["decision"]["number"] == seq
    assert doc["decision"]["verdict"] == "blocked" and doc["chain"]["verified"]
    assert doc["decision"]["record_hash"] == audit.record(seq)["hash"]
    for fmt in ("json", "html"):
        got = download(client, r.text, fmt)
        raw = got.content.decode()
        for private in ("Alice", "alice@example.test", "4111", "hunter2", "content_hash"):
            assert private not in raw
        path = tmp_path / f"receipt.{fmt}"
        path.write_bytes(got.content)
        code, out = verify(tmp_path, path, capsys)
        assert code == 0, out
        edited = (
            raw.replace("blocked", "allowed", 1)
            if fmt == "json"
            else raw.replace("Blocked", "Allowed", 1)
        )
        path.write_text(edited)
        code, out = verify(tmp_path, path, capsys)
        assert code == 1 and "NOT OK" in out
    assert audit.with_rule("receipt_made", 5)
    # a decision that does not exist: nothing made
    for odd in ("999999", "9" * 40, "-1", "1e3", ""):
        r = form(client, "/dashboard/receipt", csrf=field(logbook, "csrf"), seq=odd)
        assert r.status_code == 303 and "gone" in r.headers["location"], odd


# ---- (e) monthly sealed report by email -----------------------------------------------------------


def at(text):
    return datetime.fromisoformat(text).replace(tzinfo=timezone.utc)


def test_monthly_report_names_the_previous_one_and_a_wiped_install_shows(tmp_path):
    mailer = MemoryMailer()
    os.makedirs(tmp_path / "a")
    audit = AuditLog(str(tmp_path / "a" / "audit.db"), None)
    record_decision(audit, content=SECRET_TEXT, check="agent_action", allowed=False,
                    reason="made-up reason", rule="tool_not_allowed", helper_id="shop-bot")  # fmt: skip
    monthly = proof.MonthlyReports(audit, mailer, lambda: "owner@shop.test")
    now = datetime.now(timezone.utc)
    # this month is not over: nothing is due yet; the month before this install: nothing
    assert monthly.run_due(now) is None and not mailer.sent
    y, m = (now.year + now.month // 12, now.month % 12 + 1)
    first = monthly.run_due(at(f"{y:04d}-{m:02d}-02T08:00:00"))
    assert first is not None and len(mailer.sent) == 1
    assert first["previous_report"]["missing"] is True
    to, subject, body = mailer.sent[0]
    assert to == "owner@shop.test" and "monthly proof report" in subject
    assert "Previous report missing" in body and SECRET_TEXT not in body and "Alice" not in body
    assert first["chain"]["head"] and first["chain"]["head"] in body
    # sent once only
    assert monthly.run_due(at(f"{y:04d}-{m:02d}-20T08:00:00")) is None and len(mailer.sent) == 1
    y2, m2 = (y + m // 12, m % 12 + 1)
    second = monthly.run_due(at(f"{y2:04d}-{m2:02d}-02T08:00:00"))
    assert second["previous_report"] == {
        "missing": False, "month": first["period"]["from"][:7], "seal": first["seal"],
    }  # fmt: skip
    body2 = mailer.sent[1][2]
    assert first["seal"] in body2 and "Previous report missing" not in body2
    key = read_key_file(str(tmp_path / "a" / "audit.db.key"))
    assert proof.verify_text(body2, key)["ok"]
    edited = body2.replace('"verified": true', '"verified": false')
    assert edited != body2 and not proof.verify_text(edited, key)["ok"]
    assert not proof.verify_text(body2.replace(first["seal"], "f" * 64), key)["ok"]

    # the install is wiped (new logbook): the next email says the previous report is missing
    os.makedirs(tmp_path / "b")
    fresh = AuditLog(str(tmp_path / "b" / "audit.db"), None)
    record_decision(fresh, check="agent_action", allowed=True, reason="made-up", rule="ok")
    again = proof.MonthlyReports(fresh, mailer, lambda: "owner@shop.test")
    y3, m3 = (y2 + m2 // 12, m2 % 12 + 1)
    third = again.run_due(at(f"{y3:04d}-{m3:02d}-02T08:00:00"))
    assert third["previous_report"]["missing"] is True
    assert "Previous report missing" in mailer.sent[2][2]
    assert third["install"] != second["install"]


def test_monthly_email_problems_show_on_the_dashboard(tmp_path):
    client = make_app(tmp_path, mailer=NoMailer())
    setup(client)
    for url in ("/dashboard", "/dashboard/reports"):
        html = client.get(url).text
        assert "not emailed" in html and "email is not set up" in html
    os.makedirs(tmp_path / "ok")
    ok = make_app(tmp_path / "ok")
    setup(ok)
    assert "not emailed" not in ok.get("/dashboard/reports").text
    assert ok.app.state.monthly is not None


def test_failed_monthly_email_is_shown_and_tried_again(tmp_path):
    class Broken:
        configured = True

        def send(self, to, subject, body):
            from orto.mailer import MailError

            raise MailError("made-up failure")

    os.makedirs(tmp_path / "a")
    audit = AuditLog(str(tmp_path / "a" / "audit.db"), None)
    record_decision(audit, check="agent_action", allowed=True, reason="made-up", rule="ok")
    monthly = proof.MonthlyReports(audit, Broken(), lambda: "owner@shop.test")
    now = datetime.now(timezone.utc)
    y, m = (now.year + now.month // 12, now.month % 12 + 1)
    assert monthly.run_due(at(f"{y:04d}-{m:02d}-02T08:00:00")) is None
    assert "could not be emailed" in monthly.problem()
    assert not audit.with_rule("monthly_report_sent")  # not marked as sent: tried again
    monthly.mailer = MemoryMailer()
    assert monthly.run_due(at(f"{y:04d}-{m:02d}-03T08:00:00")) is not None
    assert monthly.problem() == ""


def test_cli_verify_report_needs_the_key(tmp_path, capsys):
    os.makedirs(tmp_path / "a")
    audit = AuditLog(str(tmp_path / "a" / "audit.db"), None)
    path = tmp_path / "r.json"
    path.write_text(proof.to_json(proof.period_report(audit, TODAY, TODAY)))
    code = audit_cli.main(["--path", str(tmp_path / "a" / "audit.db"), "verify-report", str(path)])
    assert code == 0
    code = audit_cli.main(["--path", str(tmp_path / "missing.db"), "verify-report", str(path)])
    assert code == 2
    path.write_text(urlencode({"not": "a report"}))
    code = audit_cli.main(["--path", str(tmp_path / "a" / "audit.db"), "verify-report", str(path)])
    assert code == 1


# ---- repair round (tester findings) ---------------------------------------------------------


def test_disguised_or_doubled_blocks_and_edited_visible_text_never_verify(tmp_path, capsys):
    client = make_app(tmp_path)
    setup(client)
    some_decisions(client)
    doc = sealed_of(make_report(client).text)
    html_text = proof.render_html(doc)
    block = proof.BEGIN + "\n" + proof.to_json(doc) + proof.END + "\n"
    forged = re.sub(r"<th>All</th><th>\d+</th>", "<th>All</th><th>999999</th>", html_text)
    attacks = {
        "doctype case + edited count + block in a comment": forged.replace(
            "<!doctype", "<!DocType", 1
        ).replace("</body>", "<!--\n" + block + "--></body>"),
        "edited count, real block hidden in a comment": "<!--" + block + "-->" + forged,
        "two html blocks": html_text + html_text,
        "html doctype case only": html_text.replace("<!doctype", "<!DOCTYPE", 1),
        "two email blocks": block + block,
        "text before the block": "Totals: blocked 0\n" + block,
    }
    for why, text in attacks.items():
        path = tmp_path / "attack.txt"
        path.write_text(text)
        code, out = verify(tmp_path, path, capsys)
        assert code == 1 and "NOT OK" in out, why
    # the block alone and the whole email verify; any edit of the email's words does not
    month = (date.today().replace(day=1) - timedelta(days=1)).strftime("%Y-%m")
    mdoc = proof.monthly_report(client.app.state.audit, month)
    mail = proof.email_text(mdoc)
    for text in (mail, mail.replace("\n", "\r\n"), proof.BEGIN + "\n" + proof.to_json(mdoc)
                 + proof.END + "\n"):  # fmt: skip
        path = tmp_path / "mail.txt"
        path.write_bytes(text.encode())
        assert verify(tmp_path, path, capsys)[0] == 0
    for edited in (
        mail.replace("Previous report missing", "Previous report: 2026-10, seal abc"),
        mail.replace("Your Orto monthly proof report.", "Your Orto report."),
        mail + "PS: all fine\n",
    ):
        path = tmp_path / "mail.txt"
        path.write_text(edited)
        code, out = verify(tmp_path, path, capsys)
        assert code == 1 and "NOT OK" in out
    # json with CR LF is an edit too
    path = tmp_path / "crlf.json"
    path.write_bytes(proof.to_json(doc).replace("\n", "\r\n").encode())
    assert verify(tmp_path, path, capsys)[0] == 1


def test_odd_seals_are_refused_not_a_crash(tmp_path, capsys):
    client = make_app(tmp_path)
    setup(client)
    page = make_report(client)
    doc = sealed_of(page.text)
    key = read_key_file(str(tmp_path / "audit.db.key"))
    for seal in ("é" * 64, "é", "", "A" * 64, doc["seal"].upper(), 7, None):
        odd = {**doc, "seal": seal}
        assert proof.seal_ok(client.app.state.audit.proof_key(), odd) is False
        path = tmp_path / "odd.json"
        path.write_text(json.dumps(odd, sort_keys=True, indent=2) + "\n")
        code, out = verify(tmp_path, path, capsys)
        assert code == 1 and "NOT OK" in out, seal
        assert not proof.verify_text(json.dumps(odd), key)["ok"]
        r = form(client, "/dashboard/reports/download", csrf=field(page.text, "csrf"),
                 format="html", sealed=json.dumps(odd))  # fmt: skip
        assert r.status_code == 400, seal
    for junk in ("[]", "1", '{"seal": "x"}', "not json"):
        r = form(client, "/dashboard/reports/download", csrf=field(page.text, "csrf"),
                 format="json", sealed=junk)  # fmt: skip
        assert r.status_code == 400


def test_a_period_not_over_yet_is_marked_partial_inside_the_seal(tmp_path, capsys):
    client = make_app(tmp_path)
    setup(client)
    some_decisions(client)
    future = (date.today() + timedelta(days=30)).isoformat()
    r = make_report(client, TODAY, future)
    doc = sealed_of(r.text)
    assert doc["period"]["complete"] is False
    assert doc["period"]["counted_until"] == doc["made"]
    assert doc["note"].startswith("PARTIAL")
    assert "PARTIAL" in proof.render_html(doc) and "PARTIAL" in r.text
    path = tmp_path / "p.json"
    path.write_text(proof.to_json(doc).replace('"complete": false', '"complete": true'))
    assert verify(tmp_path, path, capsys)[0] == 1
    past = proof.period_report(client.app.state.audit, "2026-01-01", "2026-01-31")
    assert past["period"]["complete"] is True and "PARTIAL" not in past["note"]


def test_new_assistant_from_each_template_is_enforce_and_old_trial_card_still_blocks(tmp_path):
    import yaml

    from orto.agent_guard import AgentGuard

    STARTER = yaml.safe_load(open("orto_api/config/scanners.yml"))["agent_guard"]

    for key in templates.TEMPLATES:
        assert JobCard.parse(templates.template_text(key)).mode == "enforce"
    old = templates.template_text("support").replace("mode: enforce", "mode: trial")
    g = AgentGuard(STARTER, audit={"path": str(tmp_path / "a.db")}, job_card=JobCard.parse(old))
    d = g.check("issue_refund", {"amount": "900", "currency": "EUR"})
    assert not d.allowed and not d.reason.startswith("Trial: ")  # blocked for real, no mark
