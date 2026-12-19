"""Connect your assistant: a page per assistant with where it stands (switched on, key,
first question heard) and copy-ready code with Orto's address, its name and one of its own
actions. The key is never shown again there; the one page that shows the key once fills it
into the code. The copied code itself works against Orto and fails closed."""

import io
import json
import re
import urllib.request
from html import unescape

from tests.test_switch_on import BOT, PAGE, active, ask, check, ready, show_token, yes

CONNECT = PAGE + "/" + BOT + "/connect"


def _code(html: str) -> str:
    return unescape(re.search(r'<pre class="copy">(.*?)</pre>', html, re.S).group(1))


def _run(code: str, client, monkeypatch) -> dict:
    """Run the copied Python code; its request goes to the test Orto."""

    def urlopen(request, timeout=None):
        r = client.post(
            request.full_url.replace("https://testserver", ""),
            content=request.data,
            headers=dict(request.header_items()),
        )
        if r.status_code != 200:
            raise OSError(r.status_code)
        return io.BytesIO(r.content)

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    space: dict = {}
    exec(compile(code.replace('print(answer["state"]', "(answer"), "connect", "exec"), space)
    return space["answer"]


def test_connect_page_shows_steps_and_code_without_the_key(tmp_path):
    client, secret, _ = active(tmp_path)
    assert f'href="{CONNECT}"' in client.get(PAGE).text
    html = client.get(CONNECT).text
    assert "Its key" in html and "Show its key (once)" in html
    assert "First question from it" in html and "Last heard" not in html
    code = _code(html)
    compile(code, "connect", "exec")
    assert 'ORTO = "https://testserver"' in code and f'NAME = "{BOT}"' in code
    assert 'KEY = "PUT-THE-KEY-HERE"' in code and "orto_h_" not in html


def test_token_page_fills_the_key_and_the_code_works(tmp_path, monkeypatch):
    client, secret, _ = active(tmp_path)
    token = show_token(client, secret)
    page = yes(client, ask(client, "token"), secret)  # a new token, shown once
    new = re.search(r"(orto_h_[A-Za-z0-9_-]{40,})", page.text).group(1)
    code = _code(page.text)
    assert f'KEY = "{new}"' in code and token not in code
    answer = _run(code, client, monkeypatch)
    assert answer["state"] == "allowed", answer  # a calm action of its own: the first test passes
    html = client.get(CONNECT).text
    assert "Last heard:" in html and new not in html


def test_the_code_fails_closed_without_orto(tmp_path, monkeypatch):
    client, secret, _ = active(tmp_path)
    code = _code(client.get(CONNECT).text)  # the placeholder key: Orto refuses it
    answer = _run(code, client, monkeypatch)
    assert answer == {"allowed": False, "state": "blocked", "reason": "Orto did not answer"}


def test_the_request_for_other_languages_is_valid_json(tmp_path):
    client, secret, _ = active(tmp_path)
    blocks = re.findall(r'<pre class="copy">(.*?)</pre>', client.get(CONNECT).text, re.S)
    body = json.loads(unescape(blocks[1]).split("\n\n", 1)[1])
    assert body["helper_id"] == BOT and body["session_id"] == "chat-1"


def test_a_check_counts_as_heard(tmp_path):
    client, secret, _ = active(tmp_path)
    assert check(client, show_token(client, secret)).status_code == 200
    assert "Last heard:" in client.get(CONNECT).text


def test_unknown_or_not_switched_on_assistant_and_no_login(tmp_path):
    client, secret, _ = ready(tmp_path)  # saved, never switched on
    assert client.get(CONNECT, follow_redirects=False).headers["location"] == PAGE
    assert client.get(PAGE + "/nobody/connect", follow_redirects=False).status_code == 303
    client.cookies.clear()
    assert client.get(CONNECT, follow_redirects=False).headers["location"] == "/dashboard"
