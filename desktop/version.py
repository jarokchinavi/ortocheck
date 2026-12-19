"""Print Orto's version (read from pyproject.toml) for the installer build.
`--info SHA` prints '0.3.16 (abc1234)' for build-info.txt (shown in the app's window title)."""
import pathlib
import re
import sys

text = (pathlib.Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(encoding="utf-8")
version = re.search(r'^version = "(.+?)"', text, re.M).group(1)
if len(sys.argv) > 2 and sys.argv[1] == "--info":
    print(f"{version} ({sys.argv[2][:7]})")
else:
    print(version)
