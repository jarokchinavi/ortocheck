"""The public roadmap page: no item twice, a date, and linked from every page."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "website"
pytestmark = pytest.mark.skipif(
    not SITE.is_dir(), reason="the website pages are not in this folder"
)


def _plain(html: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", html)).strip().lower()


def test_roadmap_has_no_double_items():
    text = (SITE / "roadmap.html").read_text()
    main = text[text.index("<main") : text.index("</main>")]
    items = [
        _plain(x) for x in re.findall(r"<(?:li|h3|h4)\b[^>]*>(.*?)</(?:li|h3|h4)>", main, re.S)
    ]
    doubles = sorted({x for x in items if items.count(x) > 1})
    assert not doubles, doubles


def test_roadmap_says_when_it_was_updated():
    assert re.search(r"Last updated: \d{1,2} \w+ 20\d\d", (SITE / "roadmap.html").read_text())


def test_every_page_links_the_roadmap():
    for page in SITE.glob("*.html"):
        assert 'href="roadmap.html"' in page.read_text(), page.name
