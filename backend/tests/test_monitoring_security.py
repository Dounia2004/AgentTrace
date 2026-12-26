import pytest
from fastapi import HTTPException

from backend.app.core.monitoring_security import require_monitoring_access


def test_monitoring_rejects_unconfigured_token(monkeypatch):
    monkeypatch.setattr(
        "backend.app.core.monitoring_security.settings.AGENTTRACE_MONITORING_TOKEN",
        None,
    )

    with pytest.raises(HTTPException) as exc:
        require_monitoring_access(token="any-token")

    assert exc.value.status_code == 503


def test_monitoring_rejects_missing_token(monkeypatch):
    monkeypatch.setattr(
        "backend.app.core.monitoring_security.settings.AGENTTRACE_MONITORING_TOKEN",
        "m" * 64,
    )

    with pytest.raises(HTTPException) as exc:
        require_monitoring_access(token=None)

    assert exc.value.status_code == 401


def test_monitoring_rejects_invalid_token(monkeypatch):
    monkeypatch.setattr(
        "backend.app.core.monitoring_security.settings.AGENTTRACE_MONITORING_TOKEN",
        "m" * 64,
    )

    with pytest.raises(HTTPException) as exc:
        require_monitoring_access(token="wrong-token")

    assert exc.value.status_code == 403


def test_monitoring_accepts_valid_token(monkeypatch):
    monkeypatch.setattr(
        "backend.app.core.monitoring_security.settings.AGENTTRACE_MONITORING_TOKEN",
        "m" * 64,
    )

    assert require_monitoring_access(token="m" * 64) is True
