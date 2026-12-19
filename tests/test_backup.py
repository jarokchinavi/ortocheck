"""Back up my data / move to a new PC (orto/backup.py) and the logbook's '@' store names.
Made-up data only."""

import json
import os
import zipfile

import pytest

from orto.audit.log import AuditLog
from orto.backup import (
    BACKUP_NAME,
    PREVIOUS_NAME,
    BackupError,
    backup_age_days,
    check_backup,
    make_backup,
    restore_backup,
)
from tests.dashboard_kit import login, make_app, setup


def _app_with_account(folder):
    folder.mkdir(parents=True, exist_ok=True)
    client = make_app(folder)
    secret, _ = setup(client)
    return client, secret


def test_backup_then_restore_at_another_place_starts_and_logs_in(tmp_path):
    """The whole point: a backup moved to a new computer (another folder path) works."""
    client, secret = _app_with_account(tmp_path / "old-pc" / "Orto")
    usb = tmp_path / "usb"
    usb.mkdir()
    made = make_backup(tmp_path / "old-pc" / "Orto", usb, version="test")  # while Orto runs
    assert made.name == BACKUP_NAME
    new = tmp_path / "new-pc" / "Users" / "someone-else" / "Orto"
    assert restore_backup(made, new) is None  # nothing there yet: nothing moved aside
    moved = make_app(new)  # starts: no "belongs at another place", no rollback refusal
    moved.clock = client.clock
    moved.app.state.accounts.clock = client.clock
    assert login(moved, secret).status_code == 303  # same account, same authenticator
    audit = moved.app.state.audit
    assert audit.warnings == []
    assert audit.verify()["ok"], audit.verify()["problem"]


def test_each_backup_replaces_the_last_and_keeps_one_previous(tmp_path):
    _app_with_account(tmp_path / "data")
    usb = tmp_path / "usb"
    usb.mkdir()
    make_backup(tmp_path / "data", usb)
    first = (usb / BACKUP_NAME).read_bytes()
    make_backup(tmp_path / "data", usb)
    make_backup(tmp_path / "data", usb)
    assert sorted(p.name for p in usb.iterdir()) == sorted([BACKUP_NAME, PREVIOUS_NAME])
    assert backup_age_days(usb) is not None and backup_age_days(usb) < 0.01
    assert backup_age_days(tmp_path / "nothing-here") is None
    assert check_backup(usb / PREVIOUS_NAME)["files"]
    assert first  # the very first one is gone: only two files, ever


def test_a_damaged_backup_is_refused_and_the_data_is_left_alone(tmp_path):
    _app_with_account(tmp_path / "data")
    usb = tmp_path / "usb"
    usb.mkdir()
    made = make_backup(tmp_path / "data", usb)
    raw = bytearray(made.read_bytes())
    raw[len(raw) // 2] ^= 0xFF
    bad = tmp_path / "bad.orto"
    bad.write_bytes(bytes(raw))
    before = sorted(p.name for p in (tmp_path / "data").iterdir())
    with pytest.raises(BackupError):
        restore_backup(bad, tmp_path / "data")
    assert sorted(p.name for p in (tmp_path / "data").iterdir()) == before


def test_restore_moves_the_current_data_aside_never_deletes_it(tmp_path):
    _app_with_account(tmp_path / "data")
    usb = tmp_path / "usb"
    usb.mkdir()
    made = make_backup(tmp_path / "data", usb)
    aside = restore_backup(made, tmp_path / "data")
    assert aside is not None and aside.exists() and (aside / "audit.db").exists()
    assert (tmp_path / "data" / "audit.db").exists()


def test_a_backup_folder_inside_the_data_folder_is_refused(tmp_path):
    _app_with_account(tmp_path / "data")
    inside = tmp_path / "data" / "backups"
    inside.mkdir()
    with pytest.raises(BackupError, match="outside"):
        make_backup(tmp_path / "data", inside)


def test_a_name_pointing_outside_the_folder_is_refused(tmp_path):
    evil = tmp_path / "evil.orto"
    with zipfile.ZipFile(evil, "w") as z:
        z.writestr("orto-backup.json", json.dumps(
            {"format": 1, "files": {"../outside.txt": "0" * 64, "orto_audit.db": "0" * 64}}))  # fmt: skip
        z.writestr("../outside.txt", "x")
        z.writestr("orto_audit.db", "x")
    with pytest.raises(BackupError):
        restore_backup(evil, tmp_path / "data")
    assert not (tmp_path / "outside.txt").exists()


def test_old_logbooks_with_full_paths_are_renamed_once_and_still_verify(tmp_path, monkeypatch):
    """Logbooks from before Dec 14 named stores by full path: they convert on the next start."""
    folder = tmp_path / "data"
    monkeypatch.setattr(AuditLog, "_store_name", lambda self, p: os.path.realpath(p))
    _app_with_account(folder)
    old = AuditLog(str(folder / "audit.db"))
    assert any(not k.startswith("store:@") for (k,) in old._conn.execute(
        "SELECT key FROM meta WHERE key LIKE 'store:%'"))  # fmt: skip
    old._conn.close()
    monkeypatch.undo()
    client = make_app(folder)  # the real code: converts
    audit = client.app.state.audit
    keys = [k for (k,) in audit._conn.execute("SELECT key FROM meta WHERE key LIKE 'store:%'")]
    assert keys and all(k.startswith("store:@") for k in keys)
    assert audit.verify()["ok"], audit.verify()["problem"]
