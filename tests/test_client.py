"""The helper client (F5b): safe when Orto cannot be reached. Local test server only,
made-up data only."""

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from orto.client import MONEY_TOOL_WORDS, OrtoClient
from orto.job_card.card import MONEY_TOOL_WORDS as CARD_MONEY_WORDS

TOKEN = "made-up-helper-token-0003"
ALLOWED = {
    "allowed": True,
    "reason": "ok",
    "rule": "r",
    "risk": 0.0,
    "tool": "t",
    "state": "allowed",
}


class _Server:
    """A tiny local server; `reply` decides each answer: (status, body bytes, headers, delay)."""

    def __init__(self):
        self.reply = (200, json.dumps(ALLOWED).encode(), {}, 0)
        self.seen = []
        self.trickle = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                outer.seen.append(
                    (self.path, self.headers.get("Authorization"), self.rfile.read(length))
                )
                code, body, headers, delay = outer.reply
                time.sleep(delay)
                try:
                    self.send_response(code)
                    headers = {"Content-Type": "application/json", **headers}
                    for k, v in headers.items():
                        if v is not None:
                            self.send_header(k, v)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    if outer.trickle:  # one byte at a time, slowly
                        for i in range(len(body)):
                            self.wfile.write(body[i : i + 1])
                            self.wfile.flush()
                            time.sleep(outer.trickle)
                    else:
                        self.wfile.write(body)
                except OSError:
                    pass

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def server():
    s = _Server()
    yield s
    s.close()


def client(url, **kw):
    return OrtoClient(url, TOKEN, helper_id="support-bot", **kw)


def test_allowed_answer_and_request_shape(server):
    d = client(server.url).check_action("search_docs", {"q": "hours"}, session_id="s1")
    assert d.allowed and d.state == "allowed"
    path, auth, body = server.seen[0]
    assert path == "/check/action" and auth == "Bearer " + TOKEN
    assert json.loads(body) == {
        "tool": "search_docs",
        "args": {"q": "hours"},
        "helper_id": "support-bot",
        "session_id": "s1",
    }


def test_waiting_answer_keeps_the_approval_id(server):
    server.reply = (
        200,
        json.dumps(
            {**ALLOWED, "allowed": False, "state": "waiting", "approval_id": "ap_" + "a" * 24}
        ).encode(),
        {},
        0,
    )
    d = client(server.url).check_action("close_account")
    assert not d.allowed and d.state == "waiting" and d.approval_id == "ap_" + "a" * 24


@pytest.mark.parametrize(
    "reply",
    [
        (500, b"oops", {}, 0),
        (503, b"", {}, 0),
        (429, b"slow down", {"Retry-After": "30"}, 0),
        (200, b"not json", {}, 0),
        (200, b"[true]", {}, 0),
        (200, json.dumps({"allowed": "yes", "reason": "", "rule": ""}).encode(), {}, 0),
        (200, json.dumps({**ALLOWED, "state": "waiting"}).encode(), {}, 0),
        (200, json.dumps({**ALLOWED, "allowed": False, "state": "allowed"}).encode(), {}, 0),
        (200, json.dumps({**ALLOWED, "state": "cleaned"}).encode(), {}, 0),
        (200, json.dumps({"allowed": True}).encode(), {}, 0),
        (
            200,
            b'{"allowed": false, "allowed": true, "reason": "", "rule": "", "state": "allowed"}',
            {},
            0,
        ),
        (200, json.dumps({k: v for k, v in ALLOWED.items() if k != "state"}).encode(), {}, 0),
        (200, json.dumps(ALLOWED).encode(), {"Content-Type": "text/html"}, 0),
        (200, json.dumps(ALLOWED).encode(), {"Content-Type": None}, 0),
        (200, b"{" + b" " * 70_000 + b"}", {}, 0),
        (200, json.dumps(ALLOWED).encode(), {}, 1.0),  # too slow: timeout
    ],
)
def test_trouble_is_never_allowed(server, reply):
    server.reply = reply
    c = client(server.url, timeout=0.3)
    for tool in ("issue_refund", "send_email", "unknown_tool"):
        d = c.check_action(tool, {"amount": "5", "currency": "EUR"})
        assert not d.allowed and d.state == "unavailable" and d.retry_after, (reply[:2], tool)
    if reply[0] == 429:
        assert d.retry_after == 30


def test_network_error_is_never_allowed():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()  # nothing listens here now
    d = client(f"http://127.0.0.1:{port}").check_action("send_email", {"to": "a@shop.test"})
    assert not d.allowed and d.state == "unavailable"


@pytest.mark.parametrize("code", [401, 403, 404, 422, 302])
def test_refusals_are_not_allowed_even_for_low_risk(server, code):
    server.reply = (code, b"{}", {"Location": "http://evil.test/"}, 0)
    d = client(server.url, low_risk_tools=["search_docs"]).check_action("search_docs")
    assert not d.allowed and d.state == "refused"
    assert len(server.seen) == 1  # a redirect is never followed


def test_low_risk_list(server):
    server.reply = (503, b"", {}, 0)
    c = client(server.url, low_risk_tools=["search_docs"])
    d = c.check_action("search_docs")
    assert d.allowed and d.rule == "orto_unavailable_low_risk"
    assert not c.check_action("send_email").allowed  # not on the list
    assert not client(server.url).check_action("search_docs").allowed  # default: empty list
    with pytest.raises(ValueError, match="money"):
        client(server.url, low_risk_tools=["issue_refund"])
    with pytest.raises(ValueError, match="money"):
        client(server.url, low_risk_tools=["PayOut"])


def test_odd_arguments_are_refused_not_raised(server):
    d = client(server.url).check_action("search_docs", {"q": float("nan")})
    assert not d.allowed and d.state == "refused"
    d = client(server.url).check_action("search_docs", {"q": object()})
    assert not d.allowed


def test_bad_setup_is_refused():
    for url in ("ftp://x", "", "http://", "http://host?x=1"):
        with pytest.raises(ValueError):
            OrtoClient(url, TOKEN)
    with pytest.raises(ValueError):
        OrtoClient("http://127.0.0.1", "")


def test_money_words_match_the_job_card():
    assert MONEY_TOOL_WORDS == CARD_MONEY_WORDS


def test_whole_answer_must_arrive_in_time(server):
    server.trickle = 0.05  # about 4 s for the whole answer, each byte well within 0.5 s
    start = time.monotonic()
    d = client(server.url, timeout=0.5).check_action("send_email")
    assert not d.allowed and d.state == "unavailable"
    assert time.monotonic() - start < 1.5


def test_environment_proxy_is_not_used_by_default(server, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")  # nothing listens there
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    assert client(server.url).check_action("search_docs").allowed
    d = client(server.url, use_env_proxy=True).check_action("search_docs")
    assert not d.allowed and d.state == "unavailable"


def test_plain_http_to_another_machine_warns():
    with pytest.warns(UserWarning, match="https"):
        OrtoClient("http://orto.example.test", TOKEN)
    import warnings

    with warnings.catch_warnings():
        warnings.simplefilter("error")
        OrtoClient("http://127.0.0.1:8000", TOKEN)
        OrtoClient("https://orto.example.test", TOKEN)


def test_blocked_answer_keeps_the_approval_id(server):
    server.reply = (
        200,
        json.dumps(
            {**ALLOWED, "allowed": False, "state": "blocked", "rule": "link_not_trusted",
             "approval_id": "ap_held1"}
        ).encode(),
        {},
        0,
    )
    d = client(server.url).check_action("search_docs", {"text": "x"}, session_id="s1")
    assert not d.allowed and d.state == "blocked" and d.approval_id == "ap_held1"
    server.reply = (
        200,
        json.dumps({**ALLOWED, "allowed": False, "state": "blocked"}).encode(),
        {},
        0,
    )
    d = client(server.url).check_action("search_docs", {"text": "x"}, session_id="s1")
    assert d.approval_id is None
