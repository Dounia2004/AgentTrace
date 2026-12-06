from datetime import datetime, timedelta, timezone
from uuid import uuid4

import jwt
import pytest

from backend.app.core.config import settings
from backend.app.modules.identity.token_service import mission_token_service


def valid_payload():
    agent_id = uuid4()
    now = datetime.now(timezone.utc).timestamp()

    return {
        "iss": "agenttrace-idp",
        "sub": "user:local-dev",
        "act": {"sub": f"agent:{agent_id}"},
        "mission_id": "mission-test",
        "scope": ["s3.read"],
        "constraints": {
            "resources": [],
            "actions": [],
            "max_depth": 3,
        },
        "iat": now,
        "exp": now + 900,
        "jti": str(uuid4()),
    }


def test_create_and_verify_token():
    agent_id = uuid4()

    token = mission_token_service.create_token(
        agent_id=agent_id,
        mission_id="mission-test-001",
        permissions=["s3.read", "s3.list"],
    )

    payload = mission_token_service.verify_token(token)

    assert payload["sub"] == "user:local-dev"
    assert payload["act"]["sub"] == f"agent:{agent_id}"
    assert payload["mission_id"] == "mission-test-001"
    assert payload["scope"] == ["s3.list", "s3.read"]
    assert payload["iss"] == "agenttrace-idp"
    assert payload["constraints"]["max_depth"] == 3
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
    payload = valid_payload()
    now = datetime.now(timezone.utc)
    payload["iat"] = now - timedelta(minutes=2)
    payload["exp"] = now - timedelta(minutes=1)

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


def test_reject_invalid_jti(monkeypatch):
    payload = valid_payload()
    payload["jti"] = "not-a-valid-uuid"

    monkeypatch.setattr(
        "backend.app.modules.identity.token_service.jwt.decode",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(ValueError, match="Invalid JWT ID claim"):
        mission_token_service.verify_token("simulated-token")


def test_reject_empty_scope_claim(monkeypatch):
    payload = valid_payload()
    payload["scope"] = []

    monkeypatch.setattr(
        "backend.app.modules.identity.token_service.jwt.decode",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(ValueError, match="Invalid scope claim"):
        mission_token_service.verify_token("simulated-token")


def test_reject_future_iat():
    payload = valid_payload()
    now = datetime.now(timezone.utc)
    payload["iat"] = now + timedelta(minutes=10)
    payload["exp"] = now + timedelta(minutes=20)

    token = jwt.encode(
        payload,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )

    with pytest.raises(ValueError):
        mission_token_service.verify_token(token)


def test_reject_expiration_before_issued_at(monkeypatch):
    payload = valid_payload()
    now = datetime.now(timezone.utc).timestamp()
    payload["iat"] = now + 600
    payload["exp"] = now + 300

    monkeypatch.setattr(
        "backend.app.modules.identity.token_service.jwt.decode",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(ValueError, match="Invalid token date claims"):
        mission_token_service.verify_token("simulated-token")


@pytest.mark.parametrize(
    ("claim", "value"),
    [
        ("iat", "tomorrow"),
        ("exp", "later"),
        ("iat", True),
        ("exp", False),
    ],
)
def test_reject_invalid_numeric_date_claims(monkeypatch, claim, value):
    payload = valid_payload()
    payload[claim] = value

    monkeypatch.setattr(
        "backend.app.modules.identity.token_service.jwt.decode",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(ValueError, match="Invalid token date claims"):
        mission_token_service.verify_token("simulated-token")


def test_reject_blank_scope_claim(monkeypatch):
    payload = valid_payload()
    payload["scope"] = [" "]

    monkeypatch.setattr(
        "backend.app.modules.identity.token_service.jwt.decode",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(ValueError, match="Invalid scope claim"):
        mission_token_service.verify_token("simulated-token")


def test_reject_blank_mission_id_claim(monkeypatch):
    payload = valid_payload()
    payload["mission_id"] = "   "

    monkeypatch.setattr(
        "backend.app.modules.identity.token_service.jwt.decode",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(ValueError, match="Invalid mission ID claim"):
        mission_token_service.verify_token("simulated-token")


def test_reject_blank_user_subject(monkeypatch):
    payload = valid_payload()
    payload["sub"] = "   "

    monkeypatch.setattr(
        "backend.app.modules.identity.token_service.jwt.decode",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(ValueError, match="Invalid user identity claim"):
        mission_token_service.verify_token("simulated-token")


def test_reject_invalid_actor_identity(monkeypatch):
    payload = valid_payload()
    payload["act"] = {"sub": "not-an-agent-uuid"}

    monkeypatch.setattr(
        "backend.app.modules.identity.token_service.jwt.decode",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(ValueError, match="Invalid actor identity claim"):
        mission_token_service.verify_token("simulated-token")


def test_reject_empty_actor_chain():
    with pytest.raises(ValueError, match="Actor chain cannot be empty"):
        mission_token_service.create_token(
            agent_id=uuid4(),
            mission_id="mission-test",
            permissions=["s3.read"],
            actor_chain=[],
        )


def test_reject_invalid_actor_chain_item():
    with pytest.raises(ValueError, match="Actor chain must contain UUID values"):
        mission_token_service.create_token(
            agent_id=uuid4(),
            mission_id="mission-test",
            permissions=["s3.read"],
            actor_chain=["not-a-uuid"],
        )


def test_reject_empty_constraints():
    with pytest.raises(ValueError, match="Invalid token constraints"):
        mission_token_service.create_token(
            agent_id=uuid4(),
            mission_id="mission-test",
            permissions=["s3.read"],
            constraints={},
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("resources", [123]),
        ("actions", [None]),
    ],
)
def test_reject_invalid_constraint_items(field, value):
    constraints = {
        "resources": [],
        "actions": [],
        "max_depth": 3,
    }
    constraints[field] = value

    with pytest.raises(ValueError, match="Invalid token constraints"):
        mission_token_service.create_token(
            agent_id=uuid4(),
            mission_id="mission-test",
            permissions=["s3.read"],
            constraints=constraints,
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("resources", [123]),
        ("actions", [" "]),
    ],
)
def test_reject_invalid_constraint_claim_items(monkeypatch, field, value):
    payload = valid_payload()
    payload["constraints"][field] = value

    monkeypatch.setattr(
        "backend.app.modules.identity.token_service.jwt.decode",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(ValueError, match="Invalid constraints claim"):
        mission_token_service.verify_token("simulated-token")


def test_reject_duplicate_agents_in_actor_chain():
    agent_id = uuid4()

    with pytest.raises(
        ValueError,
        match="Actor chain cannot contain duplicate agents",
    ):
        mission_token_service.create_token(
            agent_id=agent_id,
            mission_id="mission-test",
            permissions=["s3.read"],
            actor_chain=[agent_id, agent_id],
        )


def test_reject_actor_chain_starting_with_another_agent():
    agent_id = uuid4()
    another_agent_id = uuid4()

    with pytest.raises(
        ValueError,
        match="Actor chain must start with the current agent",
    ):
        mission_token_service.create_token(
            agent_id=agent_id,
            mission_id="mission-test",
            permissions=["s3.read"],
            actor_chain=[another_agent_id, agent_id],
        )


def test_reject_non_dict_actor_in_chain(monkeypatch):
    payload = valid_payload()
    payload["act"]["act"] = "invalid"

    monkeypatch.setattr(
        "backend.app.modules.identity.token_service.jwt.decode",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(ValueError, match="Invalid actor chain"):
        mission_token_service.verify_token("simulated-token")


def test_reject_empty_user_subject_on_creation():
    with pytest.raises(ValueError, match="User subject cannot be empty"):
        mission_token_service.create_token(
            agent_id=uuid4(),
            mission_id="mission-test",
            permissions=["s3.read"],
            user_subject=" ",
        )


def test_create_token_with_multiple_agents():
    first = uuid4()
    second = uuid4()

    token = mission_token_service.create_token(
        agent_id=first,
        mission_id="mission-test",
        permissions=["s3.read"],
        actor_chain=[first, second],
    )

    payload = mission_token_service.verify_token(token)

    assert payload["act"]["act"]["sub"] == f"agent:{second}"


def test_reject_non_dict_root_actor(monkeypatch):
    payload = valid_payload()
    payload["act"] = "invalid"

    monkeypatch.setattr(
        "backend.app.modules.identity.token_service.jwt.decode",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(ValueError, match="Invalid actor claim"):
        mission_token_service.verify_token("simulated-token")


def test_reject_malformed_actor_uuid(monkeypatch):
    payload = valid_payload()
    payload["act"]["sub"] = "agent:not-a-uuid"

    monkeypatch.setattr(
        "backend.app.modules.identity.token_service.jwt.decode",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(ValueError, match="Invalid actor identity claim"):
        mission_token_service.verify_token("simulated-token")


def test_reject_duplicate_actor_in_signed_chain(monkeypatch):
    agent_id = uuid4()
    payload = valid_payload()
    payload["act"] = {
        "sub": f"agent:{agent_id}",
        "act": {"sub": f"agent:{agent_id}"},
    }

    monkeypatch.setattr(
        "backend.app.modules.identity.token_service.jwt.decode",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(ValueError, match="Actor chain cannot contain cycles"):
        mission_token_service.verify_token("simulated-token")
