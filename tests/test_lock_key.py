"""The lock key in the password store (orto/lock_key.py): key files are locked with it, old
and restored key files are locked at the next start, a backup carries unlocked keys, and a
missing lock key refuses to start instead of making new keys."""

import os

import keyring
import pytest
from keyring.backend import KeyringBackend

from orto import lock_key
from orto.audit.log import AuditLog, read_key_file
from orto.backup import make_backup, restore_backup
from orto.job_card.limits import LimitStore


class MemoryStore(KeyringBackend):
    priority = 1

    def __init__(self) -> None:
        self.items: dict = {}

    def get_password(self, service, name):  # noqa: ANN001, ANN201
        return self.items.get((service, name))

    def set_password(self, service, name, value):  # noqa: ANN001, ANN201
        self.items[(service, name)] = value

    def delete_password(self, service, name):  # noqa: ANN001, ANN201
        self.items.pop((service, name), None)


@pytest.fixture
def store(monkeypatch, tmp_path):
    mem = MemoryStore()
    old = keyring.get_keyring()
    keyring.set_keyring(mem)
    monkeypatch.setenv("ORTO_LOCK_KEY", "os")
    monkeypatch.setenv("ORTO_LOCK_KEY_NAME", str(tmp_path / "data"))
    lock_key._cache.clear()
    yield mem
    keyring.set_keyring(old)
    lock_key._cache.clear()


def _open(data):
    audit = AuditLog(str(data / "orto_audit.db"))
    limits = LimitStore(str(data / "limits.db"), audit=audit)
    return audit, limits


def _locked(path) -> bool:
    return open(path, "rb").read().startswith(lock_key.MAGIC)


def test_new_key_files_are_locked_and_open_again(store, tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    audit, limits = _open(data)
    assert _locked(data / "orto_audit.db.key") and _locked(data / "limits.db.key")
    assert len(store.items) == 1  # one lock key for the whole data folder
    lock_key._cache.clear()
    _open(data)  # a restart opens them with the lock key
    assert len(read_key_file(str(data / "orto_audit.db.key"))) == 32


def test_old_plain_keys_are_locked_at_start(store, monkeypatch, tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    monkeypatch.setenv("ORTO_LOCK_KEY", "file")  # an older build: plain key files
    _open(data)
    assert not _locked(data / "limits.db.key")
    monkeypatch.setenv("ORTO_LOCK_KEY", "os")
    _open(data)
    assert _locked(data / "limits.db.key") and _locked(data / "orto_audit.db.key")


def test_backup_holds_unlocked_keys_and_moves_to_a_new_pc(store, monkeypatch, tmp_path):
    data, usb = tmp_path / "data", tmp_path / "usb"
    data.mkdir()
    usb.mkdir()
    audit, _ = _open(data)
    backup = make_backup(data, usb)
    import zipfile

    with zipfile.ZipFile(backup) as z:
        assert not z.read("limits.db.key").startswith(lock_key.MAGIC)
    new_pc = tmp_path / "new-pc" / "Orto"
    monkeypatch.setenv("ORTO_LOCK_KEY_NAME", str(new_pc))  # another lock key there
    restore_backup(backup, new_pc)
    _open(new_pc)
    assert _locked(new_pc / "limits.db.key")
    assert len(store.items) == 2


def test_missing_lock_key_refuses_and_keeps_the_files(store, tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    _open(data)
    before = open(data / "limits.db.key", "rb").read()
    store.items.clear()  # the password store lost it
    lock_key._cache.clear()
    with pytest.raises(ValueError, match="password store"):
        _open(data)
    assert open(data / "limits.db.key", "rb").read() == before
    assert store.items == {}  # never makes a new lock key for locked files


def test_no_password_store_keeps_plain_files(monkeypatch, tmp_path):
    from keyring.backends import fail

    old = keyring.get_keyring()
    keyring.set_keyring(fail.Keyring())
    monkeypatch.setenv("ORTO_LOCK_KEY", "os")
    lock_key._cache.clear()
    try:
        data = tmp_path / "data"
        data.mkdir()
        _open(data)
        assert not _locked(data / "limits.db.key")
        assert os.path.getsize(data / "limits.db.key") == 32
    finally:
        keyring.set_keyring(old)
        lock_key._cache.clear()
