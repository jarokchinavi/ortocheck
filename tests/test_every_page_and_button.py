"""Real-use check: a logged-in person can open every page, follow every link and press every
button without an error, and nothing sends them away from the app. Also: every file the website
pages point to exists. Made-up data only."""

from __future__ import annotations

import html as H
import re
from pathlib import Path
from typing import Any

import pytest

from tests.dashboard_kit import login, make_app, setup

SAME_SITE = {"Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded"}


def _owner(tmp_path):
    c = make_app(tmp_path)
    secret, _ = setup(c)
    login(c, secret)
    c.follow_redirects = False
    return c


def _pages(c):
    """Every dashboard page reachable by links from Home (the tour copies are left out)."""
    seen: dict[str, Any] = {}
    queue = ["/dashboard/"]
    while queue:
        url = queue.pop(0)
        if url in seen or "tour=" in url:
            continue
        r = c.get(url)
        seen[url] = r
        if r.status_code == 200 and "text/html" in r.headers.get("content-type", ""):
            for m in re.finditer(r'<a [^>]*href="(/dashboard[^"#]*)"', r.text):
                link = H.unescape(m.group(1))
                if "logout" not in link:
                    queue.append(link)
    return seen


def test_every_link_opens_without_error_or_leaving_the_app(tmp_path):
    c = _owner(tmp_path)
    pages = _pages(c)
    assert len(pages) >= 25  # the whole app was reached, not just the first page
    for url, r in pages.items():
        assert r.status_code in (200, 303), (url, r.status_code)
        if r.status_code == 303:
            where = r.headers["location"]
            assert where.startswith("/dashboard") and "login" not in where, (url, where)


def test_every_button_answers_without_a_server_error(tmp_path):
    c = _owner(tmp_path)
    forms: dict[tuple[str, str], str] = {}
    for url, r in _pages(c).items():
        if r.status_code != 200:
            continue
        for m in re.finditer(r"<form\b([^>]*)>", r.text):
            action = re.search(r'action="([^"]*)"', m.group(1))
            if action and "logout" not in action.group(1):
                forms.setdefault((H.unescape(action.group(1)), url), url)
    assert len(forms) >= 15
    for n, (action, url) in enumerate(sorted(forms)):
        folder = tmp_path / f"f{n}"
        folder.mkdir()
        c = _owner(folder)
        page = c.get(url).text
        body = next(
            (
                b
                for a, b in re.findall(
                    r'<form\b[^>]*action="([^"]*)"[^>]*>(.*?)</form>', page, re.S
                )
                if H.unescape(a) == action
            ),
            "",
        )
        data = {}
        for m in re.finditer(r"<input\b([^>]*)>", body):
            n = re.search(r'name="([^"]*)"', m.group(1))
            kind = re.search(r'type="(\w+)"', m.group(1))
            val = re.search(r'value="([^"]*)"', m.group(1))
            kind = kind.group(1) if kind else "text"
            if n and kind not in ("submit", "checkbox", "radio"):
                data[n.group(1)] = H.unescape(val.group(1)) if val else ""
        r = c.post(action, data=data, headers=SAME_SITE)
        assert r.status_code < 500 and r.status_code != 404, (action, r.status_code)
        where = r.headers.get("location", "")
        assert not where.startswith("http") and "login" not in where, (action, where)


@pytest.mark.skipif(
    not (Path(__file__).resolve().parents[1] / "website").is_dir(),
    reason="the website pages are not in this folder",
)
def test_website_pages_point_only_to_files_that_exist():
    site = Path(__file__).resolve().parent.parent / "website"
    pages = sorted(site.glob("*.html"))
    assert len(pages) >= 7
    for page in pages:
        for m in re.finditer(r'(?:href|src)="([^"#?]+)', page.read_text()):
            ref = m.group(1)
            if ref.startswith(("http", "mailto:", "tel:", "data:", "javascript:")):
                continue
            target = site / ref.lstrip("/") if ref.startswith("/") else site / ref
            assert target.exists(), (page.name, ref)
