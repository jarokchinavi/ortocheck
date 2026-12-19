"""The update notice (desktop/launcher.py): it names the newest installer above this
version, ignores drafts, other tags and links off GitHub, and stays quiet when off."""

import importlib.util
from pathlib import Path

import pytest


@pytest.fixture(scope="module")
def launcher():
    root = Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location(
        "orto_launcher_u", root / "desktop" / "launcher.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def rel(tag, draft=False, page=None):
    return {
        "tag_name": tag,
        "draft": draft,
        "html_url": page or f"https://github.com/x/y/releases/tag/{tag}",
    }


def test_newest_higher_version_wins(launcher):
    found = launcher.newer_version(
        "0.3.16", [rel("desktop-v0.3.17"), rel("desktop-v0.3.20"), rel("desktop-v0.3.9")]
    )
    assert found[0] == "0.3.20" and found[1].endswith("desktop-v0.3.20")


def test_same_or_older_is_quiet(launcher):
    assert (
        launcher.newer_version("0.3.16", [rel("desktop-v0.3.16"), rel("desktop-v0.3.10")]) is None
    )
    assert launcher.newer_version("0.10.0", [rel("desktop-v0.9.9")]) is None  # numbers, not text


def test_drafts_other_tags_and_strange_links_are_skipped(launcher):
    assert (
        launcher.newer_version(
            "0.3.16",
            [
                rel("desktop-v0.4.0", draft=True),
                rel("v9.0.0"),
                rel("desktop-v0.5.0", page="https://evil.example/download"),
            ],
        )
        is None
    )


def test_check_is_off_or_offline(launcher, monkeypatch):
    monkeypatch.setattr(launcher, "build_info", lambda: "0.3.16 (abc1234)")
    monkeypatch.setenv("ORTO_UPDATE_CHECK", "off")
    assert launcher.check_update() is None
    monkeypatch.delenv("ORTO_UPDATE_CHECK")
    monkeypatch.setattr(launcher, "UPDATE_URL", "http://127.0.0.1:9/none")
    assert launcher.check_update() is None  # no answer: no notice, no error
