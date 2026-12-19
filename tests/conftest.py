"""Shared test setup. Made-up data only."""

import io

import pytest
import structlog

from orto.util import configure_logger

API_TOKEN = "made-up-test-token"


@pytest.fixture
def api_client(tmp_path):
    """API app with bearer auth (API_TOKEN), no scanners, agent guard allowing search_docs,
    logbook in tmp_path/audit.db (app.state.audit_path), app.state.scanners."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from orto_api.app.app import register_routes
    from orto_api.app.config import AuditConfig, AuthConfig, Config

    config = Config(
        input_scanners=[],
        output_scanners=[],
        auth=AuthConfig(type="http_bearer", token=API_TOKEN),
        agent_guard={"tools": {"search_docs": {}}},
        audit=AuditConfig(path=str(tmp_path / "audit.db")),
    )
    app = FastAPI()
    scanners = {"input": [], "output": []}  # tests may append scanner objects
    register_routes(app, config, lambda: scanners["input"], lambda: scanners["output"])
    app.state.audit_path = config.audit.path
    app.state.scanners = scanners
    return TestClient(app)


@pytest.fixture
def log_once(monkeypatch):
    """log_once(content_env, **fields) -> the JSON log text of one debug line."""

    def _log(content_env: bool, event: str = "scan", **fields) -> str:
        if content_env:
            monkeypatch.setenv("ORTO_LOG_CONTENT", "1")
        else:
            monkeypatch.delenv("ORTO_LOG_CONTENT", raising=False)
        stream = io.StringIO()
        configure_logger("DEBUG", True, stream)
        structlog.getLogger("t").debug(event, **fields)
        return stream.getvalue()

    return _log
