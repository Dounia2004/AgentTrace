from datetime import datetime, timedelta, timezone
from uuid import uuid4

import jwt
import pytest

from backend.app.core.config import settings
from backend.app.modules.identity.token_service import mission_token_service


def test_create_and_verify_token():
    agent_id = uuid4()

    token = mission_token_service.create_token(
        agent_id=agent_id,
        mission_id="mission-test-001",
        permissions=["s3.read", "s3.list"],
    )

    payload = mission_token_service.verify_token(token)

    assert payload["sub"] == str(agent_id)
    assert payload["mission_id"] == "mission-test-001"
    assert payload["permissions"] == ["s3.list", "s3.read"]
    assert payload["iss"] == "agenttrace"
    assert payload["jti"]


def test_reject_tampered_token():
    token = mission_token_service.create_token(
        agent_id=uuid4(),
        mission_id="mission-test-002",
        permissions=["s3.read"],
    )

    header, payload, signature = token.split(".")
    altered_signature = ("A" if signature[0] != "A" else "B") + signature[1:]
    tampered_token = f"{header}.{payload}.{altered_signature}"

    with pytest.raises(ValueError):
        mission_token_service.verify_token(tampered_token)


def test_reject_expired_token():
    now = datetime.now(timezone.utc)

    payload = {
        "sub": str(uuid4()),
        "mission_id": "mission-expired",
        "permissions": ["s3.read"],
        "iss": "agenttrace",
        "iat": now - timedelta(minutes=2),
        "exp": now - timedelta(minutes=1),
        "jti": str(uuid4()),
    }

    expired_token = jwt.encode(
        payload,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )

    with pytest.raises(ValueError):
        mission_token_service.verify_token(expired_token)


def test_reject_empty_mission_id():
    with pytest.raises(ValueError):
        mission_token_service.create_token(
            agent_id=uuid4(),
            mission_id="   ",
            permissions=["s3.read"],
        )


def test_reject_empty_permissions():
    with pytest.raises(ValueError):
        mission_token_service.create_token(
            agent_id=uuid4(),
            mission_id="mission-test-003",
            permissions=[],
        )


def test_reject_invalid_jti():
    now = datetime.now(timezone.utc)

    payload = {
        "sub": str(uuid4()),
        "mission_id": "mission-invalid-jti",
        "permissions": ["s3.read"],
        "iss": "agenttrace",
        "iat": now,
        "exp": now + timedelta(minutes=15),
        "jti": "not-a-valid-uuid",
    }

    token = jwt.encode(
        payload,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )

    with pytest.raises(ValueError):
        mission_token_service.verify_token(token)


def test_reject_empty_permissions_claim():
    now = datetime.now(timezone.utc)

    payload = {
        "sub": str(uuid4()),
        "mission_id": "mission-empty-permissions",
        "permissions": [],
        "iss": "agenttrace",
        "iat": now,
        "exp": now + timedelta(minutes=15),
        "jti": str(uuid4()),
    }

    token = jwt.encode(
        payload,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )

    with pytest.raises(ValueError):
        mission_token_service.verify_token(token)


def test_reject_future_iat():
    now = datetime.now(timezone.utc)

    payload = {
        "sub": str(uuid4()),
        "mission_id": "mission-future-iat",
        "permissions": ["s3.read"],
        "iss": "agenttrace",
        "iat": now + timedelta(minutes=10),
        "exp": now + timedelta(minutes=20),
        "jti": str(uuid4()),
    }

    token = jwt.encode(
        payload,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )

    with pytest.raises(ValueError):
        mission_token_service.verify_token(token)


def test_reject_expiration_before_issued_at(monkeypatch):
    now = datetime.now(timezone.utc).timestamp()

    payload = {
        "sub": str(uuid4()),
        "mission_id": "mission-invalid-dates",
        "permissions": ["s3.read"],
        "iss": "agenttrace",
        "iat": now + 600,
        "exp": now + 300,
        "jti": str(uuid4()),
    }

    monkeypatch.setattr(
        "backend.app.modules.identity.token_service.jwt.decode",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(ValueError):
        mission_token_service.verify_token("simulated-token")
def test_reject_non_numeric_iat(monkeypatch):
    now = datetime.now(timezone.utc).timestamp()

    payload = {
        "sub": str(uuid4()),
        "mission_id": "mission-invalid-iat",
        "permissions": ["s3.read"],
        "iss": "agenttrace",
        "iat": "tomorrow",
        "exp": now + 900,
        "jti": str(uuid4()),
    }

    monkeypatch.setattr(
        "backend.app.modules.identity.token_service.jwt.decode",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(ValueError):
        mission_token_service.verify_token("simulated-token")


def test_reject_non_numeric_exp(monkeypatch):
    now = datetime.now(timezone.utc).timestamp()

    payload = {
        "sub": str(uuid4()),
        "mission_id": "mission-invalid-exp",
        "permissions": ["s3.read"],
        "iss": "agenttrace",
        "iat": now,
        "exp": "later",
        "jti": str(uuid4()),
    }

    monkeypatch.setattr(
        "backend.app.modules.identity.token_service.jwt.decode",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(ValueError):
        mission_token_service.verify_token("simulated-token")


def test_reject_boolean_iat(monkeypatch):
    now = datetime.now(timezone.utc).timestamp()

    payload = {
        "sub": str(uuid4()),
        "mission_id": "mission-boolean-iat",
        "permissions": ["s3.read"],
        "iss": "agenttrace",
        "iat": True,
        "exp": now + 900,
        "jti": str(uuid4()),
    }

    monkeypatch.setattr(
        "backend.app.modules.identity.token_service.jwt.decode",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(ValueError):
        mission_token_service.verify_token("simulated-token")


def test_reject_boolean_exp(monkeypatch):
    now = datetime.now(timezone.utc).timestamp()

    payload = {
        "sub": str(uuid4()),
        "mission_id": "mission-boolean-exp",
        "permissions": ["s3.read"],
        "iss": "agenttrace",
        "iat": now,
        "exp": False,
        "jti": str(uuid4()),
    }

    monkeypatch.setattr(
        "backend.app.modules.identity.token_service.jwt.decode",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(ValueError):
        mission_token_service.verify_token("simulated-token")
