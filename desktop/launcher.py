"""Orto desktop launcher: the double-click version of install.sh (Windows and Mac).

First start: makes the data folder, a private orto.env with a new admin token and the
starter config. Then it starts Orto on 127.0.0.1 only, catches the one-time setup code
(Orto prints it on stderr), and shows a small window with the code and an "Open dashboard"
button. Nothing leaves the computer. `--no-window` runs without a window (tests, servers).
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path


def ensure_streams() -> None:
    """A Windows or Mac app without a console has no stdout/stderr (None). Give it harmless ones."""
    for name in ("stdout", "stderr"):
        if getattr(sys, name) is None:
            setattr(sys, name, open(os.devnull, "w", encoding="utf-8"))


# Fix that FIRST, before any other code runs or prints (uvicorn's logging crashed on
# sys.stdout.isatty() in the Dec 14 test build).
ensure_streams()

from orto.backup import BackupError, backup_age_days, make_backup, restore_backup  # noqa: E402

PORT_DEFAULT = 8000
# Update notice: the newest installer on the download page. Orto only tells; it never
# downloads or installs anything by itself. ORTO_UPDATE_CHECK=off turns the check off.
UPDATE_URL = "https://api.github.com/repos/jarokchinavi/ortocheck/releases?per_page=20"
CODE_LINE = re.compile(r"setup code[^\n]*\n\s*([A-Za-z0-9\- ]{6,})", re.I)


def build_info() -> str:
    """'0.3.16 (abc1234)' when the build wrote build-info.txt, else ''."""
    try:
        return bundled("build-info.txt").read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def data_dir() -> Path:
    override = os.environ.get("ORTO_DATA_DIR")
    if override:
        return Path(override)
    if sys.platform == "win32":
        return Path(os.environ.get("APPDATA", Path.home())) / "Orto"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Orto"
    return Path.home() / ".local" / "share" / "orto"


def bundled(name: str) -> Path:
    """A data file shipped inside the app (PyInstaller) or next to the source."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent / "orto_api"))
    return base / name


def private_write(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def _chmod_quiet(path: Path, mode: int) -> None:
    """chmod where the system supports it (not every disk does)."""
    try:
        path.chmod(mode)
    except OSError:
        pass


def prepare(data: Path) -> Path:
    """Make the data folder, the private env file and the starter config (never overwrites)."""
    data.mkdir(parents=True, exist_ok=True)
    _chmod_quiet(data, 0o700)
    env = data / "orto.env"
    if not env.exists():
        private_write(
            env, f"AUTH_TOKEN={secrets.token_urlsafe(32)}\nAUDIT_PATH={data / 'orto_audit.db'}\n"
        )
    config = data / "scanners.yml"
    if not config.exists():
        shutil.copyfile(bundled("config/scanners.yml"), config)
        _chmod_quiet(config, 0o600)
    return config


def load_env(env_file: Path) -> None:
    for line in env_file.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip())


def free_port(start: int) -> int:
    for port in range(start, start + 20):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return port
    raise RuntimeError("No free port between %d and %d" % (start, start + 19))


class Tee:
    """Passes stderr through and keeps the one-time setup code."""

    def __init__(self, real, sink: Path) -> None:
        self.real, self.sink, self.text = real, sink, ""

    def write(self, s: str) -> int:
        self.text = (self.text + s)[-4000:]
        if self.real:
            try:
                self.real.write(s)
            except Exception:
                pass
        m = CODE_LINE.search(self.text)
        if m:
            code = m.group(1).strip()
            try:
                self.sink.write_text(code, encoding="utf-8")
                self.sink.chmod(0o600)
            except OSError:
                pass
        return len(s)

    def isatty(self) -> bool:
        return False

    encoding = "utf-8"

    def flush(self) -> None:
        if self.real:
            try:
                self.real.flush()
            except Exception:
                pass


def start_server(data: Path, port: int):
    import uvicorn  # pyright: ignore[reportMissingImports]
    from app.app import create_app  # pyright: ignore[reportMissingImports]

    os.chdir(data)
    server = uvicorn.Server(
        uvicorn.Config(
            create_app,
            factory=True,
            host="127.0.0.1",
            port=port,
            log_level="warning",
            log_config=None,
        )
    )
    server.thread = threading.Thread(target=server.run, daemon=True)  # type: ignore[attr-defined]
    server.thread.start()  # type: ignore[attr-defined]
    return server


def stop_server(server) -> None:
    """Stop Orto and wait until its files are closed (before a restore)."""
    server.should_exit = True
    thread = getattr(server, "thread", None)
    if thread is not None:
        thread.join(timeout=30)


class StartOverError(Exception):
    """Start over did not finish. `nothing_deleted` says whether the data is still whole."""

    def __init__(self, message: str, nothing_deleted: bool) -> None:
        super().__init__(message)
        self.nothing_deleted = nothing_deleted


def _remove_entry(path: Path) -> None:
    """Delete one file, one link (never its target) or one folder tree."""
    if path.is_symlink() or not path.is_dir():
        try:
            path.unlink()
        except PermissionError:  # a read-only file on Windows
            path.chmod(0o600)
            path.unlink()
        return

    def fix(func, p, _exc):  # noqa: ANN001, ANN202
        os.chmod(p, 0o700)
        func(p)

    shutil.rmtree(path, onerror=fix)


def _try_remove(path: Path) -> bool:
    try:
        _remove_entry(path)
    except OSError:
        return False
    return True


START_OVER = "start-over.request"


def request_start_over(data: Path) -> None:
    """The Orto window's Start over, after both warnings: only a note in the data folder. The
    next start deletes everything (start_over) BEFORE any store opens a file: while Orto runs,
    Windows does not let open files be deleted, and half a delete would be worse than none."""
    (data / START_OVER).unlink(missing_ok=True)  # asked before and Orto was not opened since
    private_write(data / START_OVER, "Start over: asked in the Orto window after two warnings.\n")


def start_over(data: Path, keep: frozenset[str] = frozenset()) -> None:
    """Delete everything in the Orto data folder (the folder stays) and forget the lock key.
    Refuses, with nothing deleted, unless `data` is a real Orto data folder. Backups live in
    another folder and are never touched. `keep`: names left alone (this start's own open
    orto.lock). The start-over note goes last, so a delete that stops half way is tried
    again at the next start."""
    try:
        resolved = data.resolve()
        unsafe = (
            data.is_symlink()
            or not data.is_dir()
            or not (data / "orto.env").is_file()
            or resolved == Path.home().resolve()
            or resolved.parent == resolved
        )
    except OSError as exc:
        raise StartOverError(f"{exc}", True) from exc
    if unsafe:
        raise StartOverError("This is not an Orto data folder.", True)
    last = {
        START_OVER,
        "orto.env",
    }  # kept until all else is gone: a retry still sees an Orto folder
    entries = [e for e in data.iterdir() if e.name not in keep and e.name not in last]
    left = [e.name for e in entries if not _try_remove(e)]
    if left:
        raise StartOverError("Some files could not be deleted: " + ", ".join(left[:5]), False)
    (data / "orto.env").unlink(missing_ok=True)
    (data / START_OVER).unlink(missing_ok=True)
    try:
        from orto.lock_key import forget

        forget()
    except Exception:  # noqa: BLE001 - a missing or broken password store is fine
        pass


# ---- backup settings (kept in the data folder, never inside a backup) -----------------------
REMIND_DAYS = 7


def settings(data: Path) -> dict:
    try:
        return json.loads((data / "desktop.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_settings(data: Path, values: dict) -> None:
    (data / "desktop.json").write_text(json.dumps(values, indent=1), encoding="utf-8")


def backup_status(data: Path) -> str:
    folder = settings(data).get("backup_folder")
    if not folder:
        return "No backup yet. Pick a folder outside this computer's disk, like a USB stick."
    age = backup_age_days(Path(folder))
    if age is None:
        return f"No backup yet in {folder}"
    when = "today" if age < 1 else ("1 day ago" if age < 2 else f"{int(age)} days ago")
    late = "  (time for a new one)" if age >= REMIND_DAYS else ""
    return f"Last backup: {when}{late}\n{folder}"


def needs_reminder(data: Path, s: dict | None = None) -> bool:
    """The weekly reminder: no backup in 7 days, asked at most once a day."""
    s = settings(data) if s is None else s
    if time.time() - s.get("last_reminder", 0) < 86400:
        return False
    age = backup_age_days(Path(s["backup_folder"])) if s.get("backup_folder") else None
    return age is None or age >= REMIND_DAYS


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", text)[:3])


def newer_version(current: str, releases: list) -> tuple[str, str] | None:
    """(version, download page) of the newest installer above `current`, else None."""
    best = None
    for rel in releases:
        tag, page = str(rel.get("tag_name", "")), str(rel.get("html_url", ""))
        if (
            rel.get("draft")
            or not tag.startswith("desktop-v")
            or not page.startswith("https://github.com/")
        ):
            continue
        found = tag[len("desktop-v") :]
        if _version(found) > _version(current) and (
            best is None or _version(found) > _version(best[0])
        ):
            best = (found, page)
    return best


def check_update() -> tuple[str, str] | None:
    """A newer Orto on the download page (None: none, no internet, or the check is off)."""
    import urllib.request

    current = build_info().split(" ")[0]
    if not current or os.environ.get("ORTO_UPDATE_CHECK") == "off":
        return None
    try:
        req = urllib.request.Request(UPDATE_URL, headers={"User-Agent": "Orto/" + current})
        with urllib.request.urlopen(req, timeout=10) as r:
            return newer_version(current, json.load(r))
    except Exception:
        return None


def wait_ready(port: int, seconds: int = 60) -> bool:
    import urllib.request

    end = time.time() + seconds
    while time.time() < end:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception:  # noqa: PERF203
            time.sleep(0.5)
    return False


def splash():
    """Show a window at once ("Starting Orto"): the first start can take a minute, and a click
    that shows nothing looks like a broken app. None when there is no screen to show it on."""
    try:
        import tkinter as tk

        root = tk.Tk()
    except Exception:
        return None
    root.title(("Orto " + build_info()).strip())
    try:  # the Orto icon in the title bar and taskbar (not the Tk feather)
        root.iconphoto(True, tk.PhotoImage(file=str(bundled("orto-256.png"))))
    except Exception:
        pass
    root.geometry("480x620")
    tk.Label(root, text="Starting Orto...", font=("Helvetica", 16, "bold")).pack(pady=(200, 8))
    tk.Label(root, text="The first start can take up to a minute. Please wait.").pack()
    root.update()
    return root


def ask(root, title: str, text: str, yes: str, no: str) -> bool:
    """A question with two buttons where the window's X (and Esc) means `no`. Windows greys
    out the X of a plain Yes/No message box, so the backup reminder could not be closed
    with it (Owner, Dec 18). On a Mac the system's own question stays: it has no X, and
    this box closed by itself on the Mac build machine."""
    import tkinter as tk

    if sys.platform == "darwin":
        from tkinter import messagebox

        return bool(messagebox.askyesno(title, text, parent=root))
    answer = {"yes": False}
    box = tk.Toplevel(root)
    box.title(title)
    box.resizable(False, False)
    box.transient(root)
    tk.Label(box, text=text, justify="left", wraplength=380).pack(padx=20, pady=(18, 12))
    row = tk.Frame(box)
    row.pack(pady=(0, 16))

    def close(value: bool) -> None:
        answer["yes"] = value
        box.destroy()

    tk.Button(row, text=yes, width=16, command=lambda: close(True)).pack(side="left", padx=6)
    later = tk.Button(row, text=no, width=16, command=lambda: close(False))
    later.pack(side="left", padx=6)
    box.protocol("WM_DELETE_WINDOW", lambda: close(False))
    box.bind("<Escape>", lambda _e: close(False))
    box.update_idletasks()
    box.lift()
    box.attributes("-topmost", True)  # in front of the browser, then a normal window again

    def normal_again() -> None:
        if box.winfo_exists():
            box.attributes("-topmost", False)

    # On root, not on box: a closed box frees its timer's name while the timer still runs,
    # and the next question's button could get that same name and be pressed by the timer.
    root.after(800, normal_again)
    later.focus_set()
    try:
        box.grab_set()  # answer this first
    except tk.TclError:
        pass
    root.wait_window(box)
    return answer["yes"]


def window(root, url: str, code_file: Path, server, data: Path) -> None:
    """Fill the window once Orto answers (the caller runs root.mainloop())."""
    import tkinter as tk
    from tkinter import filedialog, messagebox

    for child in root.winfo_children():
        child.destroy()
    tk.Label(root, text="Orto is running", font=("Helvetica", 16, "bold")).pack(pady=(18, 4))
    tk.Label(root, text="Only this computer can reach it.").pack()
    code_var = tk.StringVar(value="")
    tk.Label(root, text="Your one-time setup code (first start only):").pack(pady=(14, 2))
    tk.Label(root, textvariable=code_var, font=("Courier", 18, "bold")).pack()

    def refresh() -> None:
        if code_file.exists():
            code_var.set(code_file.read_text(encoding="utf-8").strip())
        else:
            code_var.set("(already used: open the dashboard and log in)")

    def copy() -> None:
        root.clipboard_clear()
        root.clipboard_append(code_var.get())

    refresh()
    tk.Button(
        root, text="Open dashboard", command=lambda: webbrowser.open(url + "/dashboard/setup")
    ).pack(pady=(14, 4))
    tk.Button(root, text="Copy code", command=copy).pack()

    # ---- Back up my data ----
    tk.Label(root, text="Back up my data", font=("Helvetica", 13, "bold")).pack(pady=(18, 2))
    status = tk.StringVar(value=backup_status(data))
    tk.Label(root, textvariable=status, fg="gray", wraplength=440, justify="center").pack()

    def pick_folder() -> str | None:
        folder = filedialog.askdirectory(
            title="Pick a folder for your Orto backup (for example a USB stick)"
        )
        if not folder:
            return None
        save_settings(data, {**settings(data), "backup_folder": folder})
        status.set(backup_status(data))
        return folder

    def back_up() -> None:
        folder = settings(data).get("backup_folder") or pick_folder()
        if not folder:
            return
        try:
            make_backup(data, Path(folder), version=build_info())
        except (BackupError, OSError) as exc:
            messagebox.showerror(
                "Backup did not work",
                f"{exc}\n\nYour last backup is safe. Pick another folder and try again.",
            )
            return
        status.set(backup_status(data))
        messagebox.showinfo(
            "Backup done",
            "Your Orto data is backed up. It replaced the last backup; the one before is kept "
            "as a spare.\n\nThe file holds your keys: keep it like a password.",
        )

    def restore() -> None:
        file = filedialog.askopenfilename(
            title="Pick your Orto backup",
            filetypes=[("Orto backup", "*.orto"), ("All files", "*.*")],
        )
        if not file:
            return
        if not ask(
            root,
            "Restore this backup?",
            "This puts the backup in place of the Orto data on this computer.\n\n"
            "Your current data is NOT deleted: it is moved to a folder next to it.\n"
            "Orto closes after the restore. Open it again to use it.",
            "Restore",
            "Cancel",
        ):
            return
        stop_server(server)
        try:
            aside = restore_backup(Path(file), data)
        except (BackupError, OSError) as exc:
            messagebox.showerror(
                "Restore did not work",
                f"{exc}\n\nNothing was changed. Open Orto again and try another file.",
            )
            root.destroy()
            return
        kept = f"\n\nYour data from before is kept in:\n{aside}" if aside else ""
        messagebox.showinfo("Restored", "The backup is in place. Open Orto again." + kept)
        root.destroy()

    def over() -> None:
        if not ask(
            root,
            "Start over? (1 of 2)",
            "Start over? Everything in Orto on this computer will be deleted: your logbook, "
            "your account and PIN, your assistants and their keys, your rules and money limits. "
            "Your assistants stop working until you connect them again.\n\n"
            "Tip: press Cancel and make a backup first.",
            "Continue",
            "Cancel",
        ):
            return
        if not ask(
            root,
            "Start over? (2 of 2)",
            "This cannot be undone. Your logbook is deleted for good. Delete everything and start over?",
            "Delete everything",
            "Cancel",
        ):
            return
        try:
            request_start_over(data)
        except OSError as exc:
            messagebox.showerror("Start over did not work", f"{exc}\n\nNothing was deleted.")
            return
        stop_server(server)
        messagebox.showinfo(
            "Orto closes now",
            "Orto closes now. Open it again: then everything is deleted and you can make a new account.",
        )
        root.destroy()

    row = tk.Frame(root)
    row.pack(pady=(8, 0))
    tk.Button(row, text="Back up now", command=back_up).pack(side="left", padx=4)
    tk.Button(row, text="Change folder", command=pick_folder).pack(side="left", padx=4)
    tk.Button(row, text="Restore a backup", command=restore).pack(side="left", padx=4)
    tk.Button(root, text="Start over", command=over).pack(pady=(8, 0))
    tk.Label(
        root,
        text="A backup holds your keys. Keep it like a password.",
        fg="gray",
    ).pack(pady=(12, 0))
    tk.Label(root, text="Closing this window stops Orto.", fg="gray").pack(pady=(6, 0))

    def remind() -> None:
        """The weekly reminder: asks when the last backup is 7 days old (once a day at most)."""
        s = settings(data)
        if needs_reminder(data, s):
            s["last_reminder"] = time.time()
            save_settings(data, s)
            if ask(
                root,
                "Time to back up",
                "Your last Orto backup is 7 or more days old (or there is none yet).\n\nBack up now?",
                "Back up now",
                "Not now",
            ):
                back_up()
        root.after(6 * 3600 * 1000, remind)  # look again in 6 hours

    root.after(4000, remind)

    # ---- Update notice: tells about a new version, never installs by itself ----
    update = tk.Label(root, text="", fg="#0b7a6e", cursor="hand2", wraplength=440)
    update.pack(pady=(10, 0))
    found: dict = {}

    def show_update() -> None:
        if "v" not in found:
            root.after(1000, show_update)
            return
        if found["v"] is None:
            return
        version, page = found["v"]
        update.config(text=f"A new version of Orto is ready: {version}. Click here to download it.")
        update.bind("<Button-1>", lambda _e: webbrowser.open(page))
        s = settings(data)
        if s.get("update_asked") != version:  # asks once per new version
            s["update_asked"] = version
            save_settings(data, s)
            if ask(
                root,
                "New version of Orto",
                f"Orto {version} is ready. Open the download page?\n\n"
                "Install it over this one: your data stays.",
                "Open the page",
                "Not now",
            ):
                webbrowser.open(page)

    def look_for_update() -> None:
        found.pop("v", None)
        threading.Thread(target=lambda: found.update(v=check_update()), daemon=True).start()
        root.after(1000, show_update)
        root.after(24 * 3600 * 1000, look_for_update)  # look again tomorrow

    root.after(8000, look_for_update)
    root.protocol(
        "WM_DELETE_WINDOW", lambda: (setattr(server, "should_exit", True), root.destroy())
    )


def first_copy(data: Path):
    """An open lock file while this is the only Orto starting or running on this data folder,
    else None. Without it a second click during "Starting Orto..." started a second Orto
    on the same files (both made the stores at the same time). The system frees the lock
    when Orto stops, also after a crash."""
    f = open(data / "orto.lock", "a+b")
    f.seek(0)  # Windows locks from the current place
    try:
        if sys.platform == "win32":
            import msvcrt

            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    return f


def wait_running(data: Path, seconds: int = 90) -> str | None:
    """The address of the Orto that runs on this data folder once it answers (it may still be
    starting), else None."""
    import urllib.request

    for _ in range(seconds):
        try:
            port = int((data / ".port").read_text(encoding="utf-8").strip())
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2) as r:
                if r.status == 200:
                    return f"http://127.0.0.1:{port}"
        except Exception:
            pass
        time.sleep(1)
    return None


def report_crash(data: Path, show: bool = True) -> None:
    """Write the error to a log in the data folder and show it, so a failure is never silent."""
    import traceback

    text = CODE_LINE.sub("setup code: (left out)", traceback.format_exc())  # testers send this file
    try:
        data.mkdir(parents=True, exist_ok=True)
        (data / "orto-error.log").write_text(text, encoding="utf-8")
    except OSError:
        pass
    if not show:
        return
    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        messagebox.showerror(
            "Orto could not start",
            "Orto could not start. Please send the file orto-error.log in this folder to the "
            "Orto team:\n\n" + str(data) + "\n\n" + text[-600:],
        )
    except Exception:
        pass


def _arg(argv: list[str], flag: str) -> str | None:
    if flag in argv:
        i = argv.index(flag)
        if i + 1 < len(argv):
            return argv[i + 1]
        raise SystemExit(f"{flag} needs a value")
    return None


def main(argv: list[str]) -> int:
    headless = "--no-window" in argv
    data = data_dir()
    # Key files are locked with a lock key in the Windows / Mac password store (orto/lock_key.py).
    os.environ.setdefault("ORTO_LOCK_KEY", "os")
    os.environ["ORTO_LOCK_KEY_NAME"] = str(data)
    # Desktop app: forgot password works on this computer without email (dashboard local_reset_ok).
    os.environ["ORTO_DESKTOP"] = "1"
    # One-shot commands (servers without a window, and the automatic checks of each build):
    #   --backup-to FOLDER   make a backup now (Orto may be running) and stop
    #   --restore FILE       put a backup in place of the data (Orto must be stopped) and stop
    target = _arg(argv, "--backup-to")
    if target is not None:
        print(
            "Backup: " + str(make_backup(data, Path(target), version=build_info())),
            file=sys.__stdout__,
        )
        return 0
    source = _arg(argv, "--restore")
    if source is not None:
        aside = restore_backup(Path(source), data)
        print(
            "Restored into " + str(data) + (f" (old data kept in {aside})" if aside else ""),
            file=sys.__stdout__,
        )
        return 0
    config = prepare(data)
    lock = first_copy(data)  # kept open while Orto runs
    if lock is None:  # a second click: show the one that runs (or is starting)
        running = wait_running(data)
        if running is None:
            raise RuntimeError("Another Orto is starting on this computer but did not answer.")
        if not headless:
            webbrowser.open(running + "/dashboard/setup")
        print("Orto is already running at " + running, file=sys.__stdout__)
        return 0
    if (data / START_OVER).is_file():  # Start over (Orto window): before any store opens a file
        start_over(data, keep=frozenset({"orto.lock"}))  # this start holds it open
        config = prepare(data)
    root = None if headless else splash()
    headless = headless or root is None  # no screen: run like --no-window
    load_env(data / "orto.env")
    # Always the data folder we are in now (a copied data folder on a new PC has another path).
    os.environ["AUDIT_PATH"] = str(data / "orto_audit.db")
    os.environ["CONFIG_FILE"] = str(config)
    port = free_port(int(os.environ.get("ORTO_PORT", PORT_DEFAULT)))
    code_file = data / ".setup-code.tmp"
    code_file.unlink(missing_ok=True)
    sys.stderr = Tee(sys.stderr, code_file)  # type: ignore[assignment]
    server = start_server(data, port)
    (data / ".port").write_text(str(port), encoding="utf-8")  # which port this start uses
    url = f"http://127.0.0.1:{port}"

    def not_answering() -> RuntimeError:
        # Never fail silently: the error goes to orto-error.log and on screen (see report_crash).
        said = getattr(sys.stderr, "text", "")[-3000:]
        return RuntimeError(f"Orto did not answer on port {port} within 60 seconds.\n{said}")

    if root is not None:
        state: dict = {}
        threading.Thread(target=lambda: state.update(ok=wait_ready(port)), daemon=True).start()

        def check() -> None:
            if "ok" not in state:
                root.after(200, check)
            elif state["ok"]:
                webbrowser.open(url + "/dashboard/setup")
                window(root, url, code_file, server, data)
            else:
                root.destroy()

        root.report_callback_exception = lambda *exc: (state.update(exc=exc[1]), root.destroy())
        root.protocol(
            "WM_DELETE_WINDOW", lambda: (setattr(server, "should_exit", True), root.destroy())
        )
        root.after(200, check)
        root.mainloop()
        if "exc" in state:
            raise state["exc"]
        if state.get("ok") is False:
            raise not_answering()
        return 0
    if not wait_ready(port):
        raise not_answering()
    print(f"Orto is running at {url}", file=sys.__stdout__)
    print(
        "Setup code: "
        + (code_file.read_text().strip() if code_file.exists() else "(already used)"),
        file=sys.__stdout__,
    )
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        server.should_exit = True
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except SystemExit:
        raise
    except BaseException:
        ensure_streams()
        report_crash(
            data_dir(), show=not {"--no-window", "--backup-to", "--restore"} & set(sys.argv)
        )
        raise SystemExit(1)
