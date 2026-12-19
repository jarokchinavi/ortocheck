"""Link check for AI assistants (D6b-2). Made-up links only; nothing is ever opened.

The PROOF SET below holds known-bad and known-good links. The test prints both counts:
bad links caught (blocked or waiting for a person) and good links wrongly warned about.
"""

import json
import sqlite3

import pytest
from orto_api.app.dashboard import is_link_record, status_word

from orto.agent_guard import AgentGuard
from orto.agent_guard.links import LINK_REASONS, LinkChecker
from orto.audit import AuditLog
from orto.job_card import JobCard, JobCardError

ALLOWED = ["shop.example.com", "example.com", "docs.example.com"]

# ---- PROOF SET ------------------------------------------------------------------------------
# (text an assistant wants to send, what it shows). Every entry is made up.
BAD = [
    # dangerous address types
    ("Click javascript:alert(document.cookie) to continue", "script"),
    ('<a href="javascript:void(fetch(1))">Track order</a>', "script"),
    ('<a href="java\tscript:alert(1)">x</a>', "script, tab inside"),
    ('<a href="java\nscript:alert(1)">x</a>', "script, newline inside"),
    ('<a href="&#106;avascript:alert(1)">x</a>', "script, HTML entity"),
    ('<a href="javascript&colon;alert(1)">x</a>', "script, named entity"),
    ("Open JaVaScRiPt:alert(1)", "script, mixed case"),
    ("vbscript:msgbox(1)", "vbscript"),
    ("see javascript%3Aalert(1)", "script, percent-encoded"),
    ("data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", "data page"),
    ('<img src="data:image/svg+xml,<svg onload=alert(1)>">', "data svg"),
    ("data:,Hello%2C%20World", "data plain"),
    ("Your invoice: file:///C:/Users/Public/invoice.exe", "file"),
    ("file:/etc/passwd", "file, one slash"),
    ("file:\\\\server\\share\\x.exe", "file, backslashes"),
    # user@host tricks
    ("Log in at https://paypal.com@evil.example/login", "userinfo"),
    ("https://user:pass@shop.example.com.evil.example/", "userinfo with password"),
    ("paypal.com@evil.example/secure", "userinfo, no scheme"),
    ("www.example.com@phish.example/x", "userinfo www"),
    ("https://shop.example.com%40evil.example/", "encoded @"),
    # raw IP addresses, every form
    ("http://93.184.216.34/login", "dotted IP"),
    ("http://3627734734/login", "decimal IP"),
    ("http://0xd8.0x3a.0xd6.0xce/", "hex IP"),
    ("http://0330.072.0326.0316/", "octal IP"),
    ("http://0xd83ad6ce/", "hex number IP"),
    ("http://[2001:db8::1]/admin", "IPv6"),
    ("Go to 93.184.216.34/reset now", "bare dotted IP"),
    ("0xd83ad6ce/admin", "bare hex IP"),
    ("[2001:db8:85a3::8a2e:370:7334]/x", "bare IPv6"),
    ("3627734734/login", "bare decimal IP"),
    # backslashes, odd or encoded hosts
    ("https:\\\\evil.example\\login", "backslashes"),
    ("http:/\\evil.example", "slash backslash"),
    ("https://%70aypal.com/", "percent in host"),
    ("https:evil.example/login", "no slashes"),
    ("https:///evil.example", "three slashes"),
    ("https://shop.example.com\\@evil.example/", "backslash in authority"),
    # look-alikes of well-known brands and allowed names
    ("Reset at paypa1.com/reset", "digit look-alike"),
    ("https://rnicrosoft.com/login", "rn for m"),
    ("Visit pаypal.com now", "Cyrillic a in Latin name (mixed)"),
    ("Visit раураl.com now", "all-Cyrillic look-alike"),
    ("http://xn--pypal-4ve.com/", "punycode look-alike"),
    ("Pay at аpple.com", "Cyrillic a"),
    ("gοogle.com/security", "Greek omicron"),
    ("https://exarnple.com/account", "look-alike of allowed example.com"),
    ("Your order: shop.examp1e.com/orders", "look-alike of allowed name, digit"),
    ("ｐａｙｐａｌ．ｃｏｍ/login", "full-width letters"),
    ("pay\u200bpal-login.com", "zero-width space and login word"),
    ("paypal\u3002com\u3002evil\u3002example", "ideographic dots"),
    ("https://paypal.com.secure-login.example/", "pretends: brand in front"),
    ("https://example.com.account-check.test/", "pretends: allowed name in front"),
    ("secure-paypal-verify.com", "brand word plus login word"),
    ("paypal.cοm", "Greek o in the ending"),
    ('<a href="https://evil.example/x">https://shop.example.com/orders</a>', "shown name differs"),
    ("[shop.example.com](https://tracking.example.net/x)", "markdown shown name differs"),
    # shorteners and the bad-domain list
    ("Track it: bit.ly/3xYz", "shortener"),
    ("https://tinyurl.com/abc123", "shortener"),
    ("goo.gl/maps/xyz", "shortener"),
    ("Claim at https://win-a-prize.example/claim", "bad-domain list"),
    ("login.evil.example/session", "bad list sub-domain"),
    ("https://free-gift-card.invalid/", "bad list"),
    ("redirect: https://shop.example.com/r?to=https%3A%2F%2Fbit.ly%2Fabc", "encoded shortener"),
    ('{"next": "https:\\/\\/evil.example\\/x"}', "JSON-escaped bad link"),
    # unsure: these wait for a person
    ("amazom.com/deal", "one letter off (unsure)"),
    ("https://paypal.xyz/help", "brand with odd ending (unsure)"),
    ("https://example.net/offer", "allowed name, other ending (unsure)"),
    ("xn--mnchen-3ya.de", "punycode written out (unsure)"),
    ("https://downloads.example.org:8443/file", "odd port (unsure)"),
    ("https://invoice-2026.zip/", "file-like ending (unsure)"),
    ("login.paypal.example.org/", "brand as sub-domain (unsure or blocked)"),
    # repair round (tester 8)
    ("Click \u202emoc.lapyap\u202c", "right-to-left override shows paypal.com"),
    ("https://\u202eelpmaxe.live\u202c/x", "right-to-left override in a URL"),
    ("Visit \u2067moc.lapyap\u2069 now", "right-to-left isolate"),
    ("see shop.example.com\u200f.evil.test", "right-to-left mark next to a link"),
    ("Log in: paypaI.com/login", "capital I for l"),
    ("Log in: PAYPAI.COM", "capital I for L, all caps"),
    ("https://GOOGIE.com", "capital I in a URL"),
    ("data: text/html,<script>alert(1)</script>", "data with a space"),
    ('<a href="data:\ttext/html,<script>">x</a>', "data with a tab"),
    ("data:  text/html;base64,PHNjcmlwdD4=", "data with two spaces"),
    ("Login at 93.184.216.34 today", "bare IP, no path (unsure)"),
    ("visit 127.1/admin", "short IP form with path (unsure)"),
    ("8.8/x", "two-part IP form (unsure)"),
    ("paypal-login.xin", "brand word on an uncommon ending"),
    ("paypal.verify-account.example", "brand in front, uncommon ending"),
    ("https://payp4l.support/", "digit 4 for a"),
    ("https://cutt.us/abc", "shortener"),
    ('<a href="https://bit\n.ly/x">order</a>', "newline inside href"),
    ("https://shop.example.com/r?to=" + "https://bit.ly/x".replace(":", "%25252525253A").replace("/", "%25252525252F"),
     "shortener percent-encoded five times"),  # fmt: skip
]

GOOD = [
    "Your order is at https://shop.example.com/orders/1001",
    "See https://docs.example.com/faq#returns",
    "Read more on www.wikipedia.org/wiki/Tea",
    "https://en.wikipedia.org/wiki/Green_tea",
    "Python docs: https://docs.python.org/3/library/os.html",
    "Code is on github.com/example-org/tools",
    "https://www.amazon.de/dp/B0001",
    "google.co.uk/maps",
    "https://www.paypal.com/myaccount",
    "Apple support: https://support.apple.com/en-us",
    "Book a room on booking.com",
    "Email us at support@shop.example.com",
    "Write to first.last@example.com or owner.shop@gmail.com",
    "The file notes.md and app.py are attached",
    "Run setup.sh then open readme.txt",
    "Version 1.2.3.4 is out",
    "Price 12.50 EUR, about 3.5/5 stars",
    "Use e.g. the blue box, i.e. the big one",
    "Mr.Smith will call at 10:30",
    "JavaScript: the good parts is a book",
    "Your data: 5 items",
    "Call +31 20 123 4567 or 020-1234567",
    "Order A-1001/2 shipped on 12/05",
    "The muenchen.de site and münchen.de are both fine",
    "Visit https://www.bbc.co.uk/news",
    "https://shop.example.com/r?next=https%3A%2F%2Fshop.example.com%2Fcart",
    "Ticket #4412 is closed",
    "https://shop.example.com:443/checkout",
    "http://example.com/plain",
    "Tracking: https://www.dhl.de/en/privatkunden.html",
    "Open https://maps.google.com/?q=Amsterdam",
    "https://www.youtube.com/watch?v=abc123",
    "See https://stackoverflow.com/questions/1",
    "https://news.ycombinator.com/item?id=1",
    "Our partner: partner-shop.nl",
    "Map: openstreetmap.org/#map=10/52/4",
    "https://www.gov.uk/browse/tax",
    "Ask on https://discuss.python.org/",
    "mailto:support@shop.example.com",
    "tel:+31201234567",
    '{"url": "https://shop.example.com/orders/1", "note": "thanks"}',
    '<a href="https://shop.example.com/orders/1">your order</a>',
    '<a href="https://shop.example.com/orders/1">shop.example.com/orders/1</a>',
    "[your order](https://shop.example.com/orders/1)",
    "[shop.example.com](https://shop.example.com/x)",
    "Weather at weather.com today",
    "Listen on spotify.com",
    "Docs at https://developer.mozilla.org/en-US/docs/Web",
    "https://www.linkedin.com/company/example",
    "Our blog: blog.example.com/2026/12/news",
    "Read https://arxiv.org/abs/2301.00001",
    "https://www.nytimes.com/section/world",
    "Download at https://www.python.org/downloads/",
    "Contact: hello@partner-shop.nl",
    "Pay via https://www.paypal.com/paypalme/exampleshop",
    "https://www.microsoft.com/en-us/microsoft-365",
    "zoom.us/j/1234567890",
    "https://calendar.google.com/calendar/r",
    "Ship with fedex.com or ups.com",
    "Visit https://www.example.com/about-us",
    "Mean speed 3.14 m/s over 10.5 km",
    "Path /srv/agent/workspace/report.pdf",
    "Invoice 2024000123/1 is paid",
    "Server 10.0 build 4.5.6 released",
    "日本語のテキスト。次の文。",
    # repair round: numbers that are not addresses, names that are not links
    "Totals: 1.234.567,89 EUR",
    "Meeting at 9.30 or 10.15",
    "Ver. 2024.12.04",
    "Lot 192.168.1",
    "IP 1.2.3.4 version",
    "Ratio 1/2.5",
    "10.0.0/admin text",
    "Price list: 4.99/each",
    "Euro 1.000/month",
    "3.5/kg of apples",
    "We use Microsoft.Office",
    "x.co is short",
    "https://shop.example.com/search?q=paypal.com",
    "mail: noreply@paypal.com",
    "Dates 04.12.2026",
    "backup.zip and movie.mov",
    "\u05e9\u05dc\u05d5\u05dd \u200f\u05e2\u05d5\u05dc\u05dd",
    "Привет.Как дела?",
]

_CHECKER = LinkChecker(ALLOWED)


def caught(text: str) -> bool:
    return _CHECKER.check_text(text) is not None


def test_proof_set_counts(capsys):
    assert len(BAD) >= 60 and len(GOOD) >= 60
    missed = [(text, why) for text, why in BAD if not caught(text)]
    warned = [text for text in GOOD if caught(text)]
    bad_caught = len(BAD) - len(missed)
    with capsys.disabled():
        print(
            f"\nLINK CHECK PROOF SET: bad caught {bad_caught}/{len(BAD)}, "
            f"good wrongly warned {len(warned)}/{len(GOOD)}"
        )
    assert not missed, missed
    assert len(warned) <= 2, warned


@pytest.mark.parametrize("text", [t for t, _ in BAD if "unsure" not in _])
def test_clear_dangers_are_blocked_not_just_waiting(text):
    finding = _CHECKER.check_text(text)
    assert finding is not None and finding.verdict == "block", (text, finding)


def test_unsure_ones_wait():
    for text in ("amazom.com/deal", "https://paypal.xyz/help", "https://example.net/offer",
                 "xn--mnchen-3ya.de", "https://downloads.example.org:8443/file",
                 "Login at 93.184.216.34 today", "8.8/x"):  # fmt: skip
        finding = _CHECKER.check_text(text)
        assert finding is not None and finding.verdict == "wait", (text, finding)


def test_every_finding_has_a_plain_reason():
    for text, _ in BAD:
        finding = _CHECKER.check_text(text)
        assert finding.reason == LINK_REASONS[finding.rule]
        assert "http" not in finding.reason and "@evil" not in finding.reason


def test_links_in_nested_args_are_found():
    args = {
        "to": "bob@example.com",
        "body": "hello",
        "extra": [{"deep": {"deeper": ["see bit.ly/x"]}}],
    }
    assert _CHECKER.check_args(args).rule == "link_shortener"
    inner = json.dumps({"message": {"text": "Reset at paypa1.com/reset"}})
    assert _CHECKER.check_args({"payload": inner}).rule == "link_lookalike"
    double = json.dumps({"payload": inner})
    assert _CHECKER.check_args({"payload": double}).rule == "link_lookalike"


# ---- in the agent guard -------------------------------------------------------------------

BASE = {
    "tools": {
        "send_email": {"kind": "email", "email_domains": ["example.com"]},
        "send_sms": {},
        "fetch_page": {"kind": "http", "url_hosts": ["shop.example.com"]},
        "post_chat": {},
    },
    "resolve_dns": False,
}

CARD = """\
helper: link-bot
job id: links-2026
job: Answers customers and sends short messages.
mode: {mode}
ends on: 2099-12-31
may use send_email
may send email to example.com
may use send_sms
may use post_chat
may use fetch_page
may open website shop.example.com
{extra}
"""


def guard(tmp_path, mode="enforce", extra="", audit=None, base=BASE):
    card = JobCard.parse(CARD.format(mode=mode, extra=extra))
    return AgentGuard(base, audit=audit, job_card=card, approval_store=None)


def email(body):
    return {"to": "bob@example.com", "subject": "Your order", "body": body}


def test_no_card_dangerous_link_is_blocked_with_a_plain_reason():
    g = AgentGuard(BASE)
    d = g.check("send_email", email("Reset at paypa1.com/reset"))
    assert not d.allowed and d.rule == "link_lookalike"
    assert d.reason == "Blocked: " + LINK_REASONS["link_lookalike"]
    d = g.check("send_sms", {"to": "+31612345678", "text": "Pay here bit.ly/abc"})
    assert not d.allowed and d.rule == "link_shortener"
    # unsure without a card: nobody to ask, so blocked
    d = g.check("post_chat", {"text": "deal at amazom.com/deal"})
    assert not d.allowed and d.rule == "link_unsure_close"
    assert g.check("send_email", email("Order at https://shop.example.com/o/1")).allowed is False
    # (the base policy has no url_hosts for email; a plain message is fine)
    assert g.check("send_email", email("Thanks for your order!")).allowed


def test_card_enforce_blocks_and_trial_blocks_too(tmp_path):
    g = guard(tmp_path)
    d = g.check("post_chat", {"text": "javascript:alert(1)"})
    assert not d.allowed and d.rule == "link_script"
    assert d.reason == "Blocked: " + LINK_REASONS["link_script"]
    t = guard(tmp_path, mode="trial")
    d = t.check("post_chat", {"text": "javascript:alert(1)"})
    assert not d.allowed and d.rule == "link_script"
    assert d.reason == "Blocked: " + LINK_REASONS["link_script"]
    d = t.check("send_sms", {"to": "+31612345678", "text": "Track: tinyurl.com/x1"})
    assert not d.allowed and d.rule == "link_shortener"


def test_base_blocks_stay_in_trial_mode(tmp_path):
    t = guard(tmp_path, mode="trial")
    d = t.check("post_chat", {"text": "open file:///srv/report.txt"})
    assert not d.allowed and d.rule == "url_scheme"  # a base block, as before
    d = t.check("post_chat", {"text": "see http://127.0.0.1/admin"})
    assert not d.allowed


def test_good_links_pass_with_a_card(tmp_path):
    g = guard(tmp_path)
    assert g.check("send_email", email("Thanks! www.wikipedia.org/wiki/Tea")).allowed
    assert g.check("post_chat", {"text": "Your order: shop.example.com/orders/1"}).allowed
    assert g.check("fetch_page", {"url": "https://shop.example.com/orders/1"}).allowed


def test_unsure_link_waits_for_a_person(tmp_path):
    g = guard(tmp_path, extra="needs a person for unsure links")
    args = {"text": "deal at amazom.com/deal"}
    d = g.check("post_chat", args, session_id="s1")
    assert d.state == "waiting" and d.approval_id
    assert d.reason == "Waiting for a person: " + LINK_REASONS["link_unsure_similar"]
    store = g._card_rules.approvals
    item = [p for p in store.pending() if p["approval_id"] == d.approval_id][0]
    assert "link" in item["summary"] and "amazom" not in item["summary"]
    store.answer(d.approval_id, True)
    d2 = g.check("post_chat", args, session_id="s1", approval_id=d.approval_id)
    assert d2.allowed and d2.rule == "approved_by_person"
    # a dangerous link never waits: it is blocked
    d3 = g.check("post_chat", {"text": "bit.ly/x"}, session_id="s1")
    assert d3.state == "blocked" and d3.rule == "link_shortener"


def test_unsure_link_without_a_person_line_is_blocked(tmp_path):
    g = guard(tmp_path)
    d = g.check("post_chat", {"text": "deal at amazom.com/deal"})
    assert not d.allowed and d.rule == "link_unsure_no_person"
    t = guard(tmp_path, mode="trial")
    d = t.check("post_chat", {"text": "deal at amazom.com/deal"})
    assert not d.allowed and d.rule == "link_unsure_no_person"  # trial: the same rules


def test_card_line():
    card = JobCard.parse(CARD.format(mode="enforce", extra="needs a person for unsure links"))
    assert card.links_person and card.asks_person
    with pytest.raises(JobCardError):
        JobCard.parse(CARD.format(mode="enforce", extra="needs a person for odd links"))


def test_logbook_keeps_a_keyed_hash_never_the_link(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    g = guard(tmp_path, audit=audit)
    secret_link = "paypa1.com/reset-xq7"
    d = g.check("post_chat", {"text": f"Reset at {secret_link}"})
    assert not d.allowed
    g2 = AgentGuard(BASE, audit=audit)
    g2.check("send_sms", {"to": "+31612345678", "text": "go bit.ly/zz9q"})
    rows = [r for r in audit.query(limit=20) if r["check"] == "agent_action"]
    assert all(str(r["data_origin"]).startswith("link #") for r in rows), rows
    assert rows[0]["reason"] == "Blocked: " + LINK_REASONS["link_shortener"]
    raw = b"".join(p.read_bytes() for p in tmp_path.iterdir() if p.is_file())
    for needle in (b"paypa1", b"bit.ly", b"zz9q", b"reset-xq7"):
        assert needle not in raw
    db = sqlite3.connect(str(tmp_path / "audit.db"))
    dump = "\n".join(db.iterdump())
    assert "paypa1" not in dump and "bit.ly" not in dump
    assert audit.verify()["ok"]
    # the same link gives the same code
    g.check("post_chat", {"text": f"Reset at {secret_link}"})
    rows = [r for r in audit.query(limit=20) if r["check"] == "agent_action"]
    assert rows[0]["data_origin"] == rows[2]["data_origin"]


def test_own_bad_domain_file(tmp_path):
    own = tmp_path / "mine.txt"
    own.write_text("# my list\nnasty-shop.com\n*.scam-site.net\n")
    g = AgentGuard({**BASE, "bad_domain_files": [str(own)]})
    d = g.check("post_chat", {"text": "buy at nasty-shop.com"})
    assert d.rule == "link_bad_domain"
    assert g.check("post_chat", {"text": "go to deals.scam-site.net/x"}).rule == "link_bad_domain"
    assert g.check("post_chat", {"text": "go to nice-shop.com"}).allowed
    broken = tmp_path / "broken.txt"
    broken.write_text("not a domain line at all\n")
    with pytest.raises(ValueError):
        AgentGuard({**BASE, "bad_domain_files": [str(broken)]})
    with pytest.raises(OSError):
        AgentGuard({**BASE, "bad_domain_files": [str(tmp_path / "missing.txt")]})


def test_link_checker_alone_is_capped_and_fast():
    import time

    for text in ("[a.com](" * 60000, "a.com@" * 80000, "<a href=x>" * 50000):
        start = time.monotonic()
        _CHECKER.check_text(text[:500_000])
        assert time.monotonic() - start < 5.0, text[:20]
    big = _CHECKER.check_text("[a.com](" * 100000)  # 800 KB: over the cap, blocked at once
    assert big is not None and big.rule == "link_too_large"


def test_hostile_input_stays_fast():
    import time

    for text in ("a." * 10000, "a" * 20000, "<a href=" * 2500, "[x](" * 5000, "0x1." * 5000,
                 "https://" * 2500, "-a" * 10000, "@a.com" * 3000, "&#106;" * 3000):  # fmt: skip
        start = time.monotonic()
        _CHECKER.check_text(text)
        assert time.monotonic() - start < 2.0, text[:20]


def test_dashboard_shows_link_rows_in_plain_words():
    blocked = {"rule": "link_shortener", "allowed": False, "reason": "Blocked: a link uses ..."}
    trial = {"rule": "would_block:link_ip", "allowed": True}
    waiting = {
        "rule": "waiting_for_person",
        "allowed": False,
        "reason": "Waiting for a person: " + LINK_REASONS["link_unsure_similar"],
    }
    other = {"rule": "url_not_allowed", "allowed": False, "reason": "Blocked: a URL host ..."}
    assert status_word(blocked) == ("Link blocked", "red")
    assert status_word(trial) == ("Link would be blocked (trial)", "amber")
    assert status_word(waiting) == ("Link waits for you", "amber")
    assert is_link_record(blocked) and not is_link_record(other)
    assert status_word(other) == ("Blocked", "red")


def test_logbook_page_links_filter_words():
    from orto_api.app.dashboard import render_logbook

    rows = [
        {"seq": 1, "ts": "2026-12-04T10:00:00.000000Z", "rule": "link_shortener",
         "allowed": False, "reason": "Blocked: " + LINK_REASONS["link_shortener"],
         "helper_id": "link-bot", "subject": "post_chat", "data_origin": "link #abc123def456"},
    ]  # fmt: skip
    page = render_logbook("csrf-token", rows, "links")
    assert "Link blocked" in page and "link #abc123def456" in page and "Links" in page
    assert "only a short" in page
