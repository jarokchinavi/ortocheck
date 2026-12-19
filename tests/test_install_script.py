"""install.sh: syntax, dry-run changes nothing, never overwrites config, files are 0600."""
import os
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "install.sh"


def _run(tmp_path, *args):
    env = dict(os.environ, ORTO_INSTALL_DIR=str(tmp_path))
    return subprocess.run(
        ["bash", str(SCRIPT), *args], env=env, capture_output=True, text=True, timeout=60
    )


def _mode(p):
    return stat.S_IMODE(p.stat().st_mode)


def test_syntax_ok():
    r = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_unknown_option_refused(tmp_path):
    assert _run(tmp_path, "--nope").returncode != 0


@pytest.mark.parametrize("port", ["0", "65536", "99999", "000080000"])
def test_port_out_of_range_refused(tmp_path, port):
    r = _run(tmp_path, "--config-only", "--port", port)
    assert r.returncode != 0 and "between 1 and 65535" in r.stderr


def test_dry_run_creates_nothing(tmp_path):
    r = _run(tmp_path, "--dry-run")
    assert r.returncode == 0, r.stderr
    assert not (tmp_path / "orto-data").exists()
    assert not (tmp_path / ".orto-venv").exists()


def test_dry_run_does_not_touch_existing_config(tmp_path):
    data = tmp_path / "orto-data"
    data.mkdir()
    env_f, cfg = data / "orto.env", data / "scanners.yml"
    env_f.write_text("AUTH_TOKEN=mine\n")
    cfg.write_text("mine: true\n")
    r = _run(tmp_path, "--dry-run")
    assert r.returncode == 0, r.stderr
    assert env_f.read_text() == "AUTH_TOKEN=mine\n"
    assert cfg.read_text() == "mine: true\n"
    assert "Keeping your existing" in r.stdout


def test_config_only_is_0600_idempotent_and_hides_token(tmp_path):
    r = _run(tmp_path, "--config-only")
    assert r.returncode == 0, r.stderr
    data = tmp_path / "orto-data"
    env_f, cfg = data / "orto.env", data / "scanners.yml"
    assert _mode(env_f) == 0o600 and _mode(cfg) == 0o600 and _mode(data) == 0o700
    token = env_f.read_text().split("AUTH_TOKEN=")[1].split("\n")[0]
    assert len(token) >= 32
    assert token not in r.stdout + r.stderr
    before = (env_f.read_bytes(), cfg.read_bytes())
    r2 = _run(tmp_path, "--config-only")
    assert r2.returncode == 0, r2.stderr
    assert (env_f.read_bytes(), cfg.read_bytes()) == before
    assert not (tmp_path / ".orto-venv").exists()


def test_docker_compose_defaults_are_safe():
    text = (ROOT / "orto_api" / "docker-compose.yml").read_text()
    assert "orto-api:" in text
    assert '"127.0.0.1:' in text  # not open to the world
    assert "AUTH_TOKEN:?" in text  # refuses to start without a token
    assert "orto-data:" in text  # data survives restarts


@pytest.mark.skipif(
    subprocess.run(["which", "shellcheck"], capture_output=True).returncode != 0,
    reason="shellcheck not installed",
)
def test_shellcheck_clean():
    assert subprocess.run(["shellcheck", str(SCRIPT)]).returncode == 0


def test_dry_run_also_shows_the_install_and_start_lines(tmp_path):
    r = _run(tmp_path, "--dry-run", "--with-checks")
    assert r.returncode == 0, r.stderr
    assert "would run" in r.stdout and "pip install" in r.stdout and "uvicorn" in r.stdout
    assert not (tmp_path / ".orto-venv").exists()
