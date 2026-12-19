import json

import pytest

PROMPT = "my secret prompt 123"


def test_server_refuses_to_start_without_auth(monkeypatch):
    from orto_api.app.app import _check_auth_function
    from orto_api.app.config import AuthConfig

    monkeypatch.delenv("ORTO_INSECURE_NO_AUTH", raising=False)
    with pytest.raises(ValueError, match="AUTH_TOKEN"):
        _check_auth_function(None)
    with pytest.raises(ValueError):
        _check_auth_function(AuthConfig(type="http_bearer", token=""))
    _check_auth_function(AuthConfig(type="http_bearer", token="x"))  # works
    _check_auth_function(AuthConfig(insecure_disable=True))  # explicit opt-out
    monkeypatch.setenv("ORTO_INSECURE_NO_AUTH", "1")
    _check_auth_function(None)  # env opt-out


def test_logs_hide_prompt_by_default(log_once):
    out = log_once(False, scanner="X", request_prompt=PROMPT)
    assert "my secret prompt" not in out
    assert json.loads(out.strip())["request_prompt"].startswith("<redacted len=20")


def test_logs_show_prompt_with_opt_in(log_once):
    assert PROMPT in log_once(True, scanner="X", request_prompt=PROMPT)
