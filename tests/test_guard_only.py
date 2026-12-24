"""Guard-only install: the heavy AI software (torch, transformers, ...) is optional."""

import subprocess
import sys
from pathlib import Path

import tomllib

ROOT = Path(__file__).resolve().parent.parent
BLOCK = (
    "import sys\n"
    "for m in ('torch','transformers','tokenizers','huggingface_hub','safetensors',"
    "'presidio_analyzer','presidio_anonymizer','tiktoken','nltk','faker','fuzzysearch',"
    "'onnxruntime','spacy'):\n    sys.modules[m] = None\n"
)


def _run(code: str) -> str:
    r = subprocess.run(
        [sys.executable, "-c", BLOCK + code], cwd=ROOT, capture_output=True, text=True
    )
    assert r.returncode == 0, r.stderr[-800:]
    return r.stdout.strip()


def test_shared_module_is_standard_library_only():
    out = _run(
        "import orto.patterns as p\n"
        "assert p.contains_card('4111 1111 1111 1111')\n"
        "assert p.email_spans('mail a@b.example now') == [(5, 16)]\n"
        "assert p.SECRET_PATTERNS\n"
        "assert p.find_ibans('DE89 3704 0044 0532 0130 00')\n"
        "print('ok')"
    )
    assert out == "ok"
    src = (ROOT / "orto" / "patterns.py").read_text()
    assert (
        [l for l in src.splitlines() if l.startswith(("import ", "from "))]
        == [
            "from __future__ import annotations",
            "import base64",  # Dec 13: decoded copies of a text (disguised_views), standard library
            "import binascii",
            "import codecs",
            "import html",
            "import re",
            "from .iban import IBAN_LENGTHS, iban_spans, iban_valid, scan_text",  # the shared IBAN helper (standard library)
        ]
    )
    iban = (ROOT / "orto" / "iban.py").read_text()
    assert [l for l in iban.splitlines() if l.startswith(("import ", "from "))] == [
        "from __future__ import annotations",
        "import re",
        "import unicodedata",
    ]


def test_guard_and_light_checks_import_without_torch():
    out = _run(
        "from orto.agent_guard.guard import AgentGuard, contains_card, email_spans\n"
        "from orto.agent_guard.policy import SECRET_PATTERNS\n"
        "from orto.input_scanners import Secrets, Regex\n"
        "from orto.output_scanners import PrivateData\n"
        "import orto_api.app.scanner\n"
        "s, ok, _ = Secrets().scan('password: hunter2hunter2')\n"
        "print('ok')"
    )
    assert out.endswith("ok")


def test_old_names_still_importable_from_agent_guard():
    from orto import patterns
    from orto.agent_guard.guard import contains_card, email_spans
    from orto.agent_guard.policy import SECRET_PATTERNS

    assert contains_card is patterns.contains_card
    assert email_spans is patterns.email_spans
    assert SECRET_PATTERNS is patterns.SECRET_PATTERNS


def test_pyproject_heavy_software_is_only_in_the_checks_extra():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    base = " ".join(data["dependencies"])
    checks = " ".join(data["optional-dependencies"]["checks"])
    for name in (
        "torch",
        "transformers",
        "tokenizers",
        "huggingface-hub",
        "safetensors",
        "presidio",
        "tiktoken",
        "nltk",
        "faker",
        "fuzzysearch",
    ):
        assert name not in base
        assert name in checks
    assert "transformers==5.10.1" in checks
    api = tomllib.loads((ROOT / "orto_api" / "pyproject.toml").read_text())["project"]
    assert "orto[checks]" in " ".join(api["optional-dependencies"]["checks"])


def test_install_script_offers_with_checks():
    out = subprocess.run(
        ["bash", str(ROOT / "install.sh"), "--dry-run", "--with-checks"],
        capture_output=True,
        text=True,
        env={
            "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin",
            "ORTO_INSTALL_DIR": "/tmp/orto-guard-only-dry",
        },
    ).stdout
    assert "[checks]" in out


def test_checks_needing_the_software_are_listed_only_as_coming_soon():
    from orto_api.app import dashboard

    assert "PromptInjection" in dashboard.COMING_SOON_LATER
    assert "Toxicity" in dashboard.COMING_SOON_LATER
