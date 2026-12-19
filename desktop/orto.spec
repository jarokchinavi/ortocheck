# PyInstaller spec: one Orto app folder for Windows (.exe) and Mac (.app). Run from the repo root:
#   pyinstaller desktop/orto.spec --noconfirm
import sys
from PyInstaller.utils.hooks import collect_all, collect_submodules, copy_metadata

datas, binaries, hidden = [], [], []
for pkg in ("app", "orto", "uvicorn", "slowapi", "structlog"):
    d, b, h = collect_all(pkg)
    datas += d; binaries += b; hidden += h
hidden += collect_submodules("uvicorn") + ["tkinter"]
# keyring finds its password stores through package metadata (lock key, orto/lock_key.py)
hidden += collect_submodules("keyring.backends")
datas += copy_metadata("keyring")
datas += [("../orto_api/config/scanners.yml", "config"), ("icons/orto-256.png", ".")]
import os
INFO = os.path.join(SPECPATH, "build-info.txt")  # SPECPATH = this file's folder (not the cwd)
if os.path.exists(INFO):  # written by the CI build: version + commit
    datas += [(INFO, ".")]
# licences travel with every copy: Orto's own (LLM Guard, MIT) and every packed package's
datas += [("../LICENSE", "."), ("../CREDITS.md", ".")]
NOTICES = os.path.join(SPECPATH, "third-party-notices.txt")  # written by desktop/notices.py
if os.path.exists(NOTICES):
    datas += [(NOTICES, ".")]

a = Analysis(["launcher.py"], pathex=["../orto_api", ".."], datas=datas, binaries=binaries,
             hiddenimports=hidden, excludes=["torch", "transformers"])
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="Orto", console=False,
          icon=os.path.join(SPECPATH, "icons", "orto.ico"))
coll = COLLECT(exe, a.binaries, a.datas, name="Orto")
if sys.platform == "darwin":
    app = BUNDLE(coll, name="Orto.app", bundle_identifier="app.orto.desktop",
                 icon=os.path.join(SPECPATH, "icons", "orto.icns"))
