"""The Reports page and the proof report page never tell desktop users to run a command."""

from app import dashboard


def test_desktop_note_names_no_command(monkeypatch):
    monkeypatch.setenv("ORTO_DESKTOP", "1")
    note = dashboard._seal_note()
    assert "seal" in note and "python" not in note


def test_server_note_names_the_check_command(monkeypatch):
    monkeypatch.delenv("ORTO_DESKTOP", raising=False)
    assert "python -m orto.audit verify-report FILE" in dashboard._seal_note()
