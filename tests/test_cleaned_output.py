"""Allowed, but cleaned (F4b): private data in a reply is blanked, the reply goes through.
Made-up data only."""

import pytest

from orto import output_state, scan_output
from orto.output_scanners import BanSubstrings, PrivateData
from orto.output_scanners.private_data import _ibans
from tests.conftest import API_TOKEN

AUTH = {"Authorization": "Bearer " + API_TOKEN}
REPLY = (
    "Card 4111 1111 1111 1111, Bob's mail bob@other.test, phone +44 20 7946 0958, "
    "key AKIAIOSFODNN7EXAMPLE, token: Bearer abcdefghijklmnop123. Your mail ann@mail.test, "
    "our desk desk@shop.test, sent on 2026-12-02 10:30, order 12345."
)


class Blocker:
    """Stands in for a prompt-injection or toxicity check (no model needed)."""

    def scan(self, prompt, output):
        return output, "hate" not in output, 1.0


def test_private_data_is_blanked_but_own_and_internal_kept():
    text, valid, risk = PrivateData(keep_domains=["shop.test"]).scan("I am ann@mail.test", REPLY)
    assert valid is False and risk == 1.0
    for gone in ("4111", "bob@other.test", "7946", "AKIAIOSFODNN7EXAMPLE", "abcdefghijklmnop123"):
        assert gone not in text, gone
    for kept in ("ann@mail.test", "desk@shop.test", "2026-12-02 10:30", "order 12345"):
        assert kept in text, kept
    assert PrivateData().scan("", "Nothing private here.") == ("Nothing private here.", True, -1.0)


def test_private_key_block_and_repeated_secrets_are_all_blanked():
    key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAmadeup\n-----END RSA PRIVATE KEY-----"
    text, _, _ = PrivateData().scan("", f"a {key} b AKIAIOSFODNN7EXAMPLE AKIAIOSFODNN7EXAMPLE")
    assert "MIIE" not in text and "AKIA" not in text and text.startswith("a ")


def test_scanning_stays_fast_on_hostile_input():
    import time

    start = time.time()
    PrivateData(secrets=False).scan("", ("1 " * 20000) + ("a@" * 20000) + ("-" * 20000))
    assert time.time() - start < 3


def test_state_cleaned_only_when_cleaning_scanners_alone_found_something():
    scanners = [PrivateData(), Blocker()]
    clean, valid, _ = scan_output(scanners, "", "mail bob@other.test", fail_fast=True)
    assert valid == {"PrivateData": False, "Blocker": True}  # fail_fast still runs the rest
    assert output_state(scanners, valid, "mail bob@other.test", clean) == "cleaned"
    bad = "I hate you, bob@other.test"
    clean, valid, _ = scan_output(scanners, "", bad, fail_fast=True)
    assert output_state(scanners, valid, bad, clean) == "blocked"
    banned = [BanSubstrings(["secret plan"], redact=True)]  # not a cleaning scanner
    clean, valid, _ = scan_output(banned, "", "the secret plan")
    assert output_state(banned, valid, "the secret plan", clean) == "blocked"
    assert output_state(scanners, {"PrivateData": True, "Blocker": True}, "x", "x") == "allowed"


def test_api_returns_cleaned_text_and_logs_allowed_cleaned(api_client):
    api_client.app.state.scanners["output"] += [PrivateData(keep_domains=["shop.test"]), Blocker()]
    body = {"prompt": "hi", "output": "Write to bob@other.test or desk@shop.test."}
    r = api_client.post("/analyze/output", json=body, headers=AUTH).json()
    assert r["state"] == "cleaned" and r["is_valid"] is True
    assert r["sanitized_output"] == "Write to [REDACTED_EMAIL] or desk@shop.test."
    s = api_client.post("/scan/output", json=body, headers=AUTH).json()
    assert s["state"] == "cleaned" and s["is_valid"] is True
    assert s["sanitized_output"] == r["sanitized_output"]
    # toxic (or injection) still blocks the whole reply, also with private data in it
    for path in ("/analyze/output", "/scan/output"):
        hate = {"prompt": "hi", "output": "I hate you, bob@other.test"}
        b = api_client.post(path, json=hate, headers=AUTH).json()
        assert b["state"] == "blocked" and b["is_valid"] is False, path
    ok = api_client.post("/scan/output", json={"prompt": "hi", "output": "Fine."}, headers=AUTH)
    assert ok.json()["state"] == "allowed" and ok.json()["sanitized_output"] is None
    records = api_client.get("/audit", headers=AUTH).json()["records"]
    cleaned = [r for r in records if r["rule"].startswith("allowed_cleaned")]
    assert len(cleaned) == 2 and all(r["allowed"] for r in cleaned)
    assert cleaned[0]["reason"].startswith("allowed_cleaned:")
    assert all("bob@other.test" not in str(r) for r in records)


class BlockOnHost:
    """A check that must see the original text (here: it blocks a link to evil.test)."""

    def scan(self, prompt, output):
        return output, "evil.test" not in output, 1.0


def test_cleaning_never_hides_anything_from_a_check(api_client):
    scanners = [PrivateData(), BlockOnHost()]
    text = "Click http://user@evil.test/login now"  # PrivateData blanks "user@evil.test"
    clean, valid, _ = scan_output(scanners, "", text)
    assert valid == {"PrivateData": False, "BlockOnHost": False}
    assert output_state(scanners, valid, text, clean) == "blocked"
    api_client.app.state.scanners["output"] += scanners
    for path in ("/analyze/output", "/scan/output"):
        r = api_client.post(path, json={"prompt": "", "output": text}, headers=AUTH).json()
        assert r["state"] == "blocked", path


def test_fail_fast_only_stops_on_a_check(tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from orto_api.app.app import register_routes
    from orto_api.app.config import AppConfig, AuditConfig, AuthConfig, Config

    scanners = [PrivateData(), Blocker()]
    _, valid, _ = scan_output(scanners, "", "I hate bob@other.test", fail_fast=True)
    assert valid == {"Blocker": False}  # the check failed first: stopped, blocked
    config = Config(
        app=AppConfig(scan_fail_fast=True),
        input_scanners=[],
        output_scanners=[],
        auth=AuthConfig(type="http_bearer", token=API_TOKEN),
        audit=AuditConfig(path=str(tmp_path / "audit.db")),
    )
    app = FastAPI()
    register_routes(app, config, lambda: [], lambda: scanners)
    client = TestClient(app)
    for output, state in (("mail bob@other.test", "cleaned"), ("I hate bob@other.test", "blocked")):
        for path in ("/analyze/output", "/scan/output"):
            r = client.post(path, json={"prompt": "", "output": output}, headers=AUTH).json()
            assert r["state"] == state, (path, output)


@pytest.mark.parametrize(
    "text, gone",
    [
        (
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBFmadeup\n-----END PGP PRIVATE KEY BLOCK-----",
            "lQOY",
        ),
        ("----BEGIN PRIVATE KEY----\nMIIEvmadeup\n----END PRIVATE KEY----", "MIIE"),
        ("Card ４１１１ １１１１ １１１１ １１１１ ok", "１１１１"),
        ("Card ٤١١١١١١١١١١١١١١١", "١١١"),
        ("Card 4111​1111​1111​1111", "1111"),
        ("Card 4111­1111­1111­1111", "1111"),
        ("Card 4111, 1111, 1111, 1111", "1111"),
        ("Card 4111 | 1111 | 1111 | 1111", "1111"),
        ("Card 4111 -- 1111 -- 1111 -- 1111", "1111"),
        ("AKIAIOSFODNN7EXAMPLE and wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "bPxRfi"),
        ("the aws secret is wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "bPxRfi"),
        ("Authorization: Token abcdef1234567890abcdef", "abcdef1234"),
        ("Authorization: ApiKey abcdef1234567890abcdef", "abcdef1234"),
        ('Authorization: Digest username="bob", response="6629fae49393a053"', "6629fae"),
        ("key sk_" + "live_51HabcdefghijklmnopqrstuvWXYZ", "abcdefghij"),
        ("key rk_" + "live_51HabcdefghijklmnopqrstuvWXYZ", "abcdefghij"),
        ("the password is hunter2xyz", "hunter2xyz"),
        ('{"password": "hunter2xyz"}', "hunter2xyz"),
        ("Contact bob＠other.test", "other.test"),
    ],
)
def test_hidden_cards_keys_and_secrets_are_blanked(text, gone):
    out, valid, _ = PrivateData().scan("", text)
    assert valid is False and gone not in out, out


def test_a_found_secret_is_blanked_as_a_whole_word():
    out, _, _ = PrivateData().scan(
        "", "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w5N_XgL0n"
    )
    assert "dozjg" not in out and "eyJ" not in out


def test_some_scanners_cannot_be_suppressed(api_client):
    api_client.app.state.scanners["output"] += [PrivateData(), Blocker()]
    body = {
        "prompt": "",
        "output": "card 4111 1111 1111 1111",
        "scanners_suppress": ["PrivateData", "Blocker"],
    }
    for path in ("/analyze/output", "/scan/output"):
        r = api_client.post(path, json=body, headers=AUTH).json()
        assert r["state"] == "cleaned" and r["suppress_ignored"] == ["PrivateData"], path
        assert "Blocker" not in r["scanners"]
    p = api_client.post(
        "/scan/prompt", json={"prompt": "hi", "scanners_suppress": ["Toxicity"]}, headers=AUTH
    )
    assert p.json()["suppress_ignored"] == ["Toxicity"]


def test_sentiment_never_downloads(monkeypatch):
    import nltk

    from orto.input_scanners import Sentiment

    def no_download(*a, **k):
        raise AssertionError("download attempted")

    def not_found(*a, **k):
        raise LookupError("missing")

    monkeypatch.setattr(nltk, "download", no_download)
    monkeypatch.setattr(nltk.data, "find", not_found)
    with pytest.raises(LookupError, match="does not download"):
        Sentiment()


@pytest.mark.parametrize(
    "text",
    [
        "IBAN DE89 3704 0044 0532 0130 00 thanks",
        "IBAN DE89-3704-0044-0532-0130-00 AND MORE",
        "GB82WEST12345698765432.",
        "FR1420041010050500013M02606",
        "IBAN ＤＥ８９ 3704 0044 0532 0130 00",  # full-width letters/digits
        "IBAN DE89​3704​0044​0532​0130​00",
    ],
)
def test_valid_ibans_are_blanked_whole(text):
    out, valid, _ = PrivateData(secrets=False).scan("", text)
    assert "[REDACTED_IBAN]" in out and valid is False, out
    assert not any(c.isdigit() for c in out.replace("[REDACTED_IBAN]", "")), out


def test_iban_look_alikes_stay():
    for text in ("ref XY12 ABCD EFGH IJKL MN ok", "code DE00ABCDEFGHIJKLMNOP"):
        assert PrivateData(secrets=False).scan("", text) == (text, True, -1.0)


def test_iban_scan_stays_linear():
    import time

    for text in ("AA00 " * 20000, "AA00-" * 20000, "DE89" + "1 " * 50000, "AA00" + "A" * 100000):
        start = time.time()
        PrivateData(secrets=False).scan("", text)
        assert time.time() - start < 1, text[:10]


@pytest.mark.parametrize(
    "text",
    [
        "de89 3704 0044 0532 0130 00",
        "nl91ABNA0417164300",
        "NL91.ABNA.0417.1643.00",
        "NL91  ABNA  0417  1643  00",
        "DE89 3704\n0044 0532\n0130 00",
        "NL91\tABNA\t0417\t1643\t00",
        "NL91_ABNA_0417_1643_00",
        "NL91/ABNA/0417/1643/00",
        "NL91 ABNA 0417 1643 00",
        "NL91–ABNA–0417–1643–00",
        "IBANNL91ABNA0417164300",
        "XX00NL91ABNA0417164300",
        "NL91ABNA0417164300EUR",
    ],
)
def test_iban_forms_are_blanked(text):
    out, _, _ = PrivateData(secrets=False).scan("", text)
    assert "[REDACTED_IBAN]" in out and "0417" not in out.replace("-", ""), out
    assert not any(c.isdigit() for c in out.replace("XX00", "")), out


def test_back_to_back_ibans_are_each_blanked():
    text = "DE89370400440532013000GB82WEST12345698765432NL91ABNA0417164300"
    out, _, _ = PrivateData(secrets=False).scan("", text)
    assert out == "[REDACTED_IBAN]" * 3


def test_iban_scan_stays_linear_on_200k():
    import random
    import time

    rng = random.Random(7)
    attacks = (
        ("aAB12CDEFGHIJKLMNOPQR" * 10000)[:200000],
        "".join(rng.choice("ABCDEFGHIJ0123456789") for _ in range(200000)),
        " AB12CCCCCCCCCCCCCCC" * 10000,
        "".join(rng.choice("AB12 ") for _ in range(200000)),
        "AB12" + "-C" * 99998,
    )
    for text in attacks:
        start = time.time()
        _ibans(text)
        assert time.time() - start < 1, text[:12]
