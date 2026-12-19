"""Write desktop/third-party-notices.txt: the licence of every package the installer packs.

MIT, BSD and Apache licences ask that their notice travels with every copy, so the CI
build runs this before PyInstaller and orto.spec puts the file in the app folder.
Run from the repo root:  python desktop/notices.py
After PyInstaller:       python desktop/notices.py --check dist  (fails if one is missing)
"""

import os
import re
import sys
from importlib import metadata

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "third-party-notices.txt")
NAMES = re.compile(r"(^|/)(LICEN[CS]E|COPYING|NOTICE|AUTHORS)[^/]*$", re.I)
SKIP = {"pip", "setuptools", "wheel", "pyinstaller", "pyinstaller-hooks-contrib", "altgraph",
        "macholib", "pefile", "pywin32-ctypes"}  # build tools, not packed


def licence_word(dist: metadata.Distribution) -> str:
    meta = dist.metadata
    word = meta.get("License-Expression") or ""
    if not word:
        short = (meta.get("License") or "").strip()
        word = short if short and "\n" not in short and len(short) < 80 else ""
    if not word:
        kinds = [c.split("::")[-1].strip() for c in meta.get_all("Classifier") or []
                 if c.startswith("License ::")]
        word = ", ".join(kinds)
    return word or "see the licence text below"


def main() -> None:
    seen, parts = set(), []
    for dist in sorted(metadata.distributions(), key=lambda d: (d.metadata["Name"] or "").lower()):
        name = dist.metadata["Name"] or "?"
        key = name.lower().replace("_", "-")
        if key in seen or key in SKIP or key.startswith("orto"):
            continue
        seen.add(key)
        texts = []
        for f in dist.files or []:
            if NAMES.search(str(f)):
                try:
                    texts.append(f.read_text(encoding="utf-8").strip())
                except (OSError, UnicodeDecodeError):
                    pass
        body = "\n\n".join(dict.fromkeys(t for t in texts if t)) or "(no licence file shipped)"
        parts.append(f"{'=' * 72}\n{name} {dist.version}\nLicence: {licence_word(dist)}\n\n{body}\n")
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("Orto includes these open-source packages. Their licences follow.\n"
                 "Orto itself is based on LLM Guard by Protect AI (MIT): see LICENSE and "
                 "CREDITS.md next to this file.\n\n" + "\n".join(parts))
    print(f"{len(parts)} packages -> {OUT}")


def check(folder: str) -> None:
    wanted = {"LICENSE", "CREDITS.md", "third-party-notices.txt"}
    found = {f for _, _, files in os.walk(folder) for f in files if f in wanted}
    print("licence files in the app:", sorted(found))
    if found != wanted:
        sys.exit(f"missing: {sorted(wanted - found)}")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--check"]:
        check(sys.argv[2])
    else:
        main()
