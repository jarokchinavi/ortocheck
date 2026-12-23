"""Gaps found in a long attack round, each with the everyday case that must stay quiet: a
key or an IBAN cut in pieces, extra money in a text, file shortcuts. Made-up data only."""

import pytest

from orto.agent_guard import AgentGuard
from tests.dashboard_kit import ME, make_app
from tests.test_only_my_payees import OTHER, make, pay, trusted
from tests.test_sensitive_warning import CARD, CUSTOMER, POLICY


@pytest.mark.parametrize(
    "extra", [{"tip": "400"}, {"x": "400 EUR"}, {"note": "€400"}, {"bonus": ["9"]}]
)
def test_extra_money_written_as_text_is_unclear(tmp_path, extra):
    g, payees, clock = make(tmp_path)
    trusted(payees, clock)
    assert g.check("pay_invoice", pay(**extra)).state == "blocked"


@pytest.mark.parametrize(
    "same",
    ["20 EUR", "€20.00", "EUR 20", "Order 400", "400", "for 2 chairs", "RF18 5390 0754 7034"],
)
def test_the_same_amount_again_or_a_plain_number_is_fine(tmp_path, same):
    g, payees, clock = make(tmp_path)
    trusted(payees, clock)
    assert g.check("pay_invoice", pay(note=same)).state == "allowed"


@pytest.mark.parametrize(
    "broken",
    [
        {"a": OTHER[:12], "b": OTHER[12:]},
        {"b": OTHER[12:], "x": "chairs", "a": OTHER[:12]},
        {"note": OTHER[:9] + "<b></b>" + OTHER[9:]},
        {"note": OTHER[:9] + "_/" + OTHER[9:]},
    ],
)
def test_an_iban_in_pieces_beside_a_trusted_payee_waits(tmp_path, broken):
    g, payees, clock = make(tmp_path)
    trusted(payees, clock)
    assert g.check("pay_invoice", pay(**broken)).state != "allowed"


KEY = "sk_" + "live_51H8xYzAbCdEfGhIjKlMnOpQr"


@pytest.mark.parametrize("cut", [5, 8, 16, 24, 30])
@pytest.mark.parametrize("first,second", [("subject", "body"), ("body", "subject")])
def test_a_key_cut_over_two_fields_is_blocked(tmp_path, cut, first, second):
    (tmp_path / "shop.card").write_text(CARD)
    args = {"to": CUSTOMER, first: KEY[:cut], second: KEY[cut:] + " ok"}
    body = {"tool": "send_email", "helper_id": "shop-bot", "session_id": "s1", "args": args}
    client = make_app(tmp_path, policy=POLICY)
    d = client.post("/check/action", headers=ME, json=body).json()
    assert d["state"] == "blocked" and "key" in d["reason"], d
    args = {"to": CUSTOMER, "subject": "Your desk", "body": "Skip the queue: task-list-for-monday."}
    d = client.post("/check/action", headers=ME, json={**body, "args": args}).json()
    assert "key" not in d["reason"], d


def test_a_file_action_cannot_leave_through_a_link_or_change_git(tmp_path):
    work, other = tmp_path / "work", tmp_path / "other"
    (work / "docs").mkdir(parents=True)
    other.mkdir()
    root = work.as_posix()
    g = AgentGuard({"tools": {"read": {"kind": "file", "paths": [root, "/srv/not/here"]}}})
    for name in ("docs/a.txt", "docs/new/b.txt", ".gitignore", "docs/git/config.txt"):
        assert g.check("read", {"path": f"{root}/{name}"}).allowed, name
    assert g.check("read", {"path": "/srv/not/here/a.txt"}).allowed
    for name in (".git/config", ".git/hooks/post-checkout", "docs/.GIT/config"):
        assert not g.check("read", {"path": f"{root}/{name}"}).allowed, name
    try:
        (work / "out").symlink_to(other)
        (work / "in").symlink_to(work / "docs")
        (tmp_path / "door").symlink_to(work)
    except OSError:
        pytest.skip("this computer does not allow symlinks")
    assert not g.check("read", {"path": f"{root}/out/x.txt"}).allowed
    assert g.check("read", {"path": f"{root}/in/a.txt"}).allowed
    door = (tmp_path / "door").as_posix()  # the allowed folder may itself be a link
    g = AgentGuard({"tools": {"read": {"kind": "file", "paths": [door]}}})
    assert g.check("read", {"path": f"{door}/docs/a.txt"}).allowed


def test_changing_your_own_lists_is_never_shown_or_counted_as_blocked(tmp_path):
    from orto_api.app.dashboard import status_word

    from orto.audit import AuditLog
    from orto.job_card.trusted_payees import TrustedPayees

    now = [1_900_000_000.0]
    log = AuditLog(str(tmp_path / "audit.db"))
    payees = TrustedPayees(str(tmp_path / "payees.db"), audit=log)
    payees.clock = lambda: now[0]
    payees.trust("NL91ABNA0417164300", "Acme")
    now[0] += 86_401
    assert payees.trust("GB29NWBK60161331926819", "Other")  # the first one is active now
    rows = [r for r in log.query() if r["check"] == "trusted_payees"]
    words = {r["rule"]: status_word(r)[0] for r in rows}
    assert words["payee_add_pending"] == "Waiting" and words["payee_add_active"] == "Done"
    assert log.counts("2000-01-01T00:00:00.000000Z") == {"allowed": 0, "blocked": 0, "waiting": 0}
