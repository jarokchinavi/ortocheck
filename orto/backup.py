"""Back up and restore Orto's whole data folder (Owner design, Dec 14 2026).

One file, "Orto backup.orto" (a zip), in a folder the owner picks once. Each new backup
replaces it; the one before stays as "Orto backup (previous).orto", so a backup made right
after something went wrong never wipes the last good one. Only these two files, ever.

A backup is a correct copy while Orto runs:
- The logbook goes FIRST: its database is copied while holding its write lock, so the
  database and its anchor file match. Every store copied after it has a write counter at
  least as high as the one the logbook saw (counters only go up), which is exactly what
  Orto checks at start (an older store copy is refused as a rollback).
- Each database is copied with SQLite's own backup (includes unwritten WAL pages).
- The new file is checked (zip, every file's SHA-256, every database's integrity) BEFORE
  it replaces anything. A failed backup leaves the old backups untouched.

The file holds the keys: anyone with it can read the data. Keep it like a password.
Restore checks the file the same way, never writes outside the data folder, and moves the
current data folder aside (never deletes it).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import time
import zipfile
import zlib
from pathlib import Path

from orto import lock_key

BACKUP_NAME = "Orto backup.orto"
PREVIOUS_NAME = "Orto backup (previous).orto"
FORMAT = 1
MANIFEST = "orto-backup.json"
LOGBOOK = "orto_audit.db"  # the usual name; the logbook is found by its .anchor file
# Never in a backup: one-time or machine-only files, and SQLite's side files (the copy
# taken with SQLite's backup already holds their content).
SKIP_NAMES = {".setup-code.tmp", "orto-error.log", "desktop.json", "orto.pid", "orto.log", ".port", "orto.lock"}
SKIP_SUFFIXES = ("-wal", "-shm", "-journal", ".tmp")


class BackupError(Exception):
    """A backup or restore that did not happen (the message is for the owner)."""


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _copy_db(src: Path, dst: Path, hold_lock: bool = False, also: list[Path] | None = None,
             extra_out: Path | None = None) -> None:  # fmt: skip
    """SQLite's own online copy. hold_lock: a second connection keeps writers out while the
    copy (and the `also` side files) is made, so database and anchor match. (SQLite cannot
    copy through the connection that holds the write lock itself.)"""
    holder = None
    if hold_lock:
        holder = sqlite3.connect(str(src), timeout=30, isolation_level=None)
        holder.execute("BEGIN IMMEDIATE")  # waits for a running write, then blocks writers
    try:
        source = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=30)
        try:
            target = sqlite3.connect(str(dst))
            try:
                source.backup(target)
            finally:
                target.close()
        finally:
            source.close()
        for side in also or []:
            if side.exists() and extra_out is not None:
                shutil.copy2(side, extra_out / side.name)
    finally:
        if holder is not None:
            try:
                holder.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            holder.close()


def _files_of(data: Path) -> list[Path]:
    out = []
    for p in sorted(data.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        if p.name in SKIP_NAMES or p.name.endswith(SKIP_SUFFIXES):
            continue
        out.append(p)
    return out


def _is_db(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def check_backup(file: Path) -> dict:
    """The manifest of a good backup file; BackupError if anything does not fit."""
    try:
        with zipfile.ZipFile(file) as z:
            if z.testzip() is not None:
                raise BackupError("The backup file is damaged.")
            manifest = json.loads(z.read(MANIFEST))
            if manifest.get("format") != FORMAT:
                raise BackupError("This backup was made by a different Orto version.")
            names = set(z.namelist()) - {MANIFEST}
            if names != set(manifest["files"]):
                raise BackupError("The backup file is incomplete.")
            with tempfile.TemporaryDirectory() as tmp:
                for name, digest in manifest["files"].items():
                    _safe_name(name)
                    out = Path(tmp) / "f"
                    with z.open(name) as src, open(out, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    if _sha256(out) != digest:
                        raise BackupError("The backup file was changed or is damaged.")
                    if _is_db(out):
                        con = sqlite3.connect(str(out))
                        try:
                            ok = con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                        finally:
                            con.close()
                        if not ok:
                            raise BackupError(f"A database in the backup is damaged: {name}")
            book = manifest.get("logbook", LOGBOOK)
            if book not in manifest["files"] or book + ".anchor" not in manifest["files"]:
                raise BackupError("The backup has no logbook.")
            return manifest
    except BackupError:
        raise
    except FileNotFoundError as exc:
        raise BackupError(f"The backup file was not found: {file}") from exc
    except (zipfile.BadZipFile, KeyError, ValueError, OSError, EOFError, zlib.error,
            sqlite3.Error) as exc:  # fmt: skip
        raise BackupError("This backup file is damaged or is not an Orto backup.") from exc


def _safe_name(name: str) -> str:
    """A name inside the backup may only point inside the data folder."""
    p = Path(name)
    if p.is_absolute() or ".." in p.parts or name.startswith(("/", "\\")) or ":" in name:
        raise BackupError("The backup file holds a name that points outside its folder.")
    return name


def find_logbook(data: Path) -> str:
    """The logbook's file name: the database that has an anchor file next to it."""
    found = sorted(a.name[: -len(".anchor")] for a in Path(data).glob("*.anchor"))
    found = [name for name in found if (Path(data) / name).is_file()]
    if not found:
        raise BackupError("There is no Orto data to back up yet.")
    if len(found) > 1:
        raise BackupError("The Orto data folder holds more than one logbook.")
    return found[0]


def make_backup(data: Path, folder: Path, version: str = "") -> Path:
    """Back up `data` into `folder` (replaces the last backup; keeps one previous)."""
    data, folder = Path(data).resolve(), Path(folder).resolve()
    logbook = find_logbook(data)
    if folder == data or data in folder.parents:
        raise BackupError("Pick a folder outside the Orto data folder (for example a USB stick).")
    if not folder.is_dir():
        raise BackupError(f"The backup folder does not exist: {folder}")
    tmp_zip = folder / f".{BACKUP_NAME}.{os.getpid()}.tmp"
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        # 1. the logbook first, with its anchor, while no one can write to it
        _copy_db(data / logbook, stage / logbook, hold_lock=True,
                 also=[data / (logbook + ".anchor")], extra_out=stage)  # fmt: skip
        done = {logbook, logbook + ".anchor"}
        # 2. everything else (stores after the logbook: their counters can only be higher)
        for path in _files_of(data):
            rel = path.relative_to(data).as_posix()
            if rel in done:
                continue
            out = stage / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            if _is_db(path):
                _copy_db(path, out)
            elif path.suffix == ".key":  # unlocked: the backup must open on another PC
                out.write_bytes(lock_key.unseal(path.read_bytes(), str(path)))
                os.chmod(out, 0o600)
            else:
                shutil.copy2(path, out)
            done.add(rel)
        files = {rel: _sha256(stage / rel) for rel in sorted(done) if (stage / rel).exists()}
        manifest = {
            "format": FORMAT, "made": int(time.time()), "orto": version, "logbook": logbook,
            "files": files,
        }  # fmt: skip
        try:
            with zipfile.ZipFile(tmp_zip, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr(MANIFEST, json.dumps(manifest, indent=1))
                for rel in files:
                    z.write(stage / rel, rel)
            with open(tmp_zip, "r+b") as f:  # Windows: fsync needs a file open for writing
                os.fsync(f.fileno())
            check_backup(tmp_zip)  # never replace a good backup with a bad one
        except BaseException:
            tmp_zip.unlink(missing_ok=True)
            raise
    current, previous = folder / BACKUP_NAME, folder / PREVIOUS_NAME
    if current.exists():
        _replace(current, previous)
    _replace(tmp_zip, current)
    return current


def _replace(src: Path, dst: Path, tries: int = 40) -> None:
    """os.replace, retried for a few seconds: on Windows a virus scanner or the search indexer
    can hold a just-written file for a moment, which makes renaming its folder fail."""
    for i in range(tries):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if i == tries - 1:
                raise
            time.sleep(0.25)


def restore_backup(file: Path, data: Path) -> Path | None:
    """Put a backup in place of `data` (Orto must be stopped). The current data folder is
    moved aside, never deleted; returns where it went (None if there was nothing)."""
    file, data = Path(file).resolve(), Path(data).resolve()
    manifest = check_backup(file)
    staging = data.parent / (data.name + f".restoring-{os.getpid()}")
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True)
    try:
        with zipfile.ZipFile(file) as z:
            for name in manifest["files"]:
                out = staging / _safe_name(name)
                out.parent.mkdir(parents=True, exist_ok=True)
                with z.open(name) as src, open(out, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                os.chmod(out, 0o600)
        try:
            staging.chmod(0o700)
        except OSError:
            pass
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    aside = None
    if data.exists() and any(data.iterdir()):
        aside = data.parent / (data.name + time.strftime(" (before restore %Y-%m-%d %H%M%S)"))
        _replace(data, aside)
    elif data.exists():
        data.rmdir()
    _replace(staging, data)
    return aside


def backup_age_days(folder: Path | None) -> float | None:
    """Days since the last backup in `folder` (None: no backup there)."""
    if not folder:
        return None
    current = Path(folder) / BACKUP_NAME
    if not current.exists():
        return None
    return (time.time() - current.stat().st_mtime) / 86400
