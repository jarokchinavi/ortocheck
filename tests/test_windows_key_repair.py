"""Dec 14 Windows test: "the key file of the trusted recipient store is damaged" at start.

Builds before 0.3.16 wrote key files in Windows text mode (every byte 10 became 13 10); the
fixed build read them as they are and refused them. Such a key is repaired once the store's
tag proves it right. New key files are written whole, and a second click during
"Starting Orto..." no longer starts a second Orto on the same files."""

import importlib.util
import sys
from pathlib import Path

import pytest

from orto.audit.log import AuditLog
from orto.job_card.trusted_recipients import TrustedRecipients


def test_new_key_file_is_whole_and_leaves_no_temp(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    TrustedRecipients(str(tmp_path / "r.db"), audit=audit).close()
    assert (tmp_path / "r.db.key").stat().st_size == 32
    assert not list(tmp_path.glob("*.tmp"))


def test_key_from_an_old_windows_build_is_repaired(tmp_path):
    for n in range(300):  # a store whose random key holds byte 10 (about 1 in 8)
        db = str(tmp_path / f"r{n}.db")
        audit = AuditLog(str(tmp_path / f"audit{n}.db"))
        TrustedRecipients(db, audit=audit).close()
        key = Path(db + ".key").read_bytes()
        if b"\n" in key:
            break
    assert b"\n" in key
    Path(db + ".key").write_bytes(key.replace(b"\n", b"\r\n"))  # what text mode wrote
    TrustedRecipients(db, audit=audit).close()
    assert Path(db + ".key").read_bytes() == key
    assert not list(tmp_path.glob("*.tmp"))


def test_a_wrong_key_stays_refused(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    TrustedRecipients(str(tmp_path / "r.db"), audit=audit).close()
    (tmp_path / "r.db.key").write_bytes(b"\x01" * 31 + b"\r\n")
    with pytest.raises(ValueError, match="damaged"):
        TrustedRecipients(str(tmp_path / "r.db"), audit=audit)


def test_only_one_orto_per_data_folder(tmp_path):
    root = Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location("orto_launcher", root / "desktop" / "launcher.py")
    launcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launcher)
    first = launcher.first_copy(tmp_path)
    assert first is not None
    if sys.platform != "win32":  # flock is per open file, so a second open is refused
        assert launcher.first_copy(tmp_path) is None
    first.close()
    again = launcher.first_copy(tmp_path)
    assert again is not None
    again.close()
