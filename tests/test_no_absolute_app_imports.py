"""The installed package is `app`; an import of `orto_api.app...` inside it breaks outside the repo."""
from pathlib import Path


def test_app_package_has_no_orto_api_imports():
    root = Path(__file__).resolve().parent.parent / "orto_api" / "app"
    bad = [p.name for p in root.rglob("*.py") if "orto_api.app" in p.read_text(encoding="utf-8")]
    assert not bad, bad
