# Orto desktop installers (Windows + Mac)

Goal: a business with no technical person downloads one file, double-clicks, and Orto runs.
UNSIGNED on purpose (Owner decision Dec 14: no paid signing yet).

- `launcher.py`: first start makes the data folder (Windows %APPDATA%\Orto, Mac ~/Library/Application Support/Orto), a private `orto.env` with a new admin token and the starter config; starts Orto on 127.0.0.1 only; shows a small window with the one-time setup code and "Open dashboard". `--no-window` = headless (tests). Closing the window stops Orto. `ORTO_DATA_DIR` overrides the data folder.
- `orto.spec`: PyInstaller bundle (Guard + dashboard + API, no heavy message checks).
- `orto-windows.iss`: Inno Setup script -> `Orto-Setup.exe` (per-user, no admin rights, optional desktop icon and start-with-computer).
- `.github/workflows/desktop.yml`: builds both on GitHub (Windows and Mac runners), uploads `Orto-Setup.exe` and `Orto.dmg`; a tag `desktop-v*` attaches them to a pre-release.

CI Dec 14 (run 49354971667): Windows `Orto-Setup.exe` (~24 MB) and Mac `Orto.dmg` (~31 MB) both BUILT. Not yet click-tested on a real PC or Mac. The temporary branch trigger in desktop.yml stays until that test passes.
Tested on Linux only: launcher + bundled app start and serve /dashboard/setup. The Windows/Mac builds run in CI; a human must double-click them once on a real PC and Mac.
Warnings users will see (unsigned): Windows "More info > Run anyway"; Mac right-click > Open (macOS 15: also System Settings > Privacy & Security > Open Anyway).
BUILT Dec 14: Back up my data (window buttons: Back up now, Change folder, Restore a backup; weekly reminder after 7 days, asked at most once a day; one backup file replaced each time + one previous kept; code in orto/backup.py). One-shot flags: --backup-to FOLDER, --restore FILE (CI uses them: backup while running, restore in another folder, start).
NOT done yet: app icon, "Connect your assistant" screen, phone link (tunnel), auto-update, MCP plug.
