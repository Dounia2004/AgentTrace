import pytest
from uuid import uuid4
from fastapi import HTTPException
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.modules.identity.schemas import AgentCreate
from backend.app.modules.identity.service import agent_registry
from backend.app.modules.identity.token_service import mission_token_service
from backend.app.modules.delegation.schemas import DelegationCreate
from backend.app.modules.delegation.service import delegation_service

client = TestClient(app)


@pytest.fixture
def exchange_setup():
    agent_registry.agents.clear()
    delegation_service.delegations.clear()
    delegation_service.mission_roots.clear()
    delegation_service.mission_states.clear()

    parent = agent_registry.create_agent(
        AgentCreate(
            name="Parent Agent",
            owner="Security Team",
            allowed_tools=["s3.read", "s3.write"],
        )
    )

    child = agent_registry.create_agent(
        AgentCreate(
            name="Child Agent",
            owner="Security Team",
            allowed_tools=["s3.read"],
        )
    )

    mission_id = "mission-exchange-test"

    delegation_service.register_mission_root(
        mission_id=mission_id,
        agent_id=parent.id,
    )

    delegation_service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id=mission_id,
            delegated_permissions=["s3.read"],
        )
    )

    token = mission_token_service.create_token(
        agent_id=parent.id,
        mission_id=mission_id,
        permissions=["s3.read", "s3.write"],
        constraints={
            "resources": [],
            "actions": [],
            "max_depth": 3,
        },
    )

    return parent, child, token


def test_successful_token_exchange(exchange_setup):
    parent, child, token = exchange_setup

    response = client.post(
        "/token/exchange",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "child_agent_id": str(child.id),
            "scope": ["s3.read"],
        },
    )

    assert response.status_code == 200

    child_payload = mission_token_service.verify_token(
        response.json()["access_token"]
    )

    assert child_payload["scope"] == ["s3.read"]
    assert child_payload["sub"] == "user:local-dev"
    assert child_payload["act"]["sub"] == f"agent:{child.id}"
    assert child_payload["act"]["act"]["sub"] == f"agent:{parent.id}"


def test_exchange_rejects_excessive_scope(exchange_setup):
    parent, child, token = exchange_setup

    response = client.post(
        "/token/exchange",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "child_agent_id": str(child.id),
            "scope": ["s3.write"],
        },
    )

    assert response.status_code == 403


def test_exchange_rejects_unknown_child(exchange_setup):
    parent, child, token = exchange_setup

    response = client.post(
        "/token/exchange",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "child_agent_id": str(uuid4()),
            "scope": ["s3.read"],
        },
    )

    assert response.status_code == 403


def test_exchange_rejects_revoked_delegation(exchange_setup):
    parent, child, token = exchange_setup

    delegation = next(iter(delegation_service.delegations.values()))

    delegation_service.revoke_delegation(
        delegation_id=delegation.id,
        actor_id=parent.id,
    )

    response = client.post(
        "/token/exchange",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "child_agent_id": str(child.id),
            "scope": ["s3.read"],
        },
    )

    assert response.status_code == 403


def test_exchange_rejects_expired_delegation(exchange_setup):
    from datetime import datetime, timedelta, timezone

    parent, child, token = exchange_setup

    delegation = next(iter(delegation_service.delegations.values()))
    delegation.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)

    response = client.post(
        "/token/exchange",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "child_agent_id": str(child.id),
            "scope": ["s3.read"],
        },
    )

    assert response.status_code == 403


def test_exchange_rejects_inactive_child(exchange_setup):
    parent, child, token = exchange_setup

    child.is_active = False

    response = client.post(
        "/token/exchange",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "child_agent_id": str(child.id),
            "scope": ["s3.read"],
        },
    )

    assert response.status_code == 403


def test_exchange_rejects_exceeded_max_depth(exchange_setup):
    parent, child, token = exchange_setup

    token = mission_token_service.create_token(
        agent_id=parent.id,
        mission_id="mission-exchange-test",
        permissions=["s3.read"],
        constraints={
            "resources": [],
            "actions": [],
            "max_depth": 0,
        },
    )

    response = client.post(
        "/token/exchange",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "child_agent_id": str(child.id),
            "scope": ["s3.read"],
        },
    )

    assert response.status_code == 403


def test_exchange_rejects_resource_escalation(exchange_setup):
    parent, child, token = exchange_setup

    token = mission_token_service.create_token(
        agent_id=parent.id,
        mission_id="mission-exchange-test",
        permissions=["s3.read"],
        constraints={
            "resources": ["s3://finance/report.pdf"],
            "actions": ["read"],
            "max_depth": 3,
        },
    )

    response = client.post(
        "/token/exchange",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "child_agent_id": str(child.id),
            "scope": ["s3.read"],
            "constraints": {
                "resources": ["s3://other/private.pdf"],
                "actions": ["read"],
                "max_depth": 2,
            },
        },
    )

    assert response.status_code == 403


def test_exchange_rejects_action_escalation(exchange_setup):
    parent, child, token = exchange_setup

    token = mission_token_service.create_token(
        agent_id=parent.id,
        mission_id="mission-exchange-test",
        permissions=["s3.read"],
        constraints={
            "resources": ["s3://finance/report.pdf"],
            "actions": ["read"],
            "max_depth": 3,
        },
    )

    response = client.post(
        "/token/exchange",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "child_agent_id": str(child.id),
            "scope": ["s3.read"],
            "constraints": {
                "resources": ["s3://finance/report.pdf"],
                "actions": ["write"],
                "max_depth": 2,
            },
        },
    )

    assert response.status_code == 403


def test_exchange_schema_rejects_empty_scope_permission():
    from pydantic import ValidationError
    from backend.app.modules.token_exchange.schemas import TokenExchangeRequest

    with pytest.raises(ValidationError):
        TokenExchangeRequest(
            child_agent_id=str(uuid4()),
            scope=[""],
        )


def test_exchange_schema_rejects_duplicate_scope():
    from pydantic import ValidationError
    from backend.app.modules.token_exchange.schemas import TokenExchangeRequest

    with pytest.raises(ValidationError):
        TokenExchangeRequest(
            child_agent_id=str(uuid4()),
            scope=["s3.read", "s3.read"],
        )


def test_exchange_rejects_invalid_child_agent_id(exchange_setup):
    parent, child, token = exchange_setup

    response = client.post(
        "/token/exchange",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "child_agent_id": "not-a-valid-uuid",
            "scope": ["s3.read"],
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid child agent ID"


def test_exchange_rejects_invalid_resource_constraints(exchange_setup):
    parent, child, token = exchange_setup

    response = client.post(
        "/token/exchange",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "child_agent_id": str(child.id),
            "scope": ["s3.read"],
            "constraints": {
                "resources": "invalid",
                "actions": [],
                "max_depth": 2,
            },
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid constraints"


def test_exchange_rejects_excessive_child_max_depth(exchange_setup):
    parent, child, token = exchange_setup

    response = client.post(
        "/token/exchange",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "child_agent_id": str(child.id),
            "scope": ["s3.read"],
            "constraints": {
                "resources": [],
                "actions": [],
                "max_depth": 3,
            },
        },
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "Invalid delegation depth constraint"


def test_exchange_rejects_wrong_mission_root(exchange_setup, monkeypatch):
    from backend.app.modules.token_exchange.service import token_exchange_service

    parent, child, token = exchange_setup
    payload = mission_token_service.verify_token(token)

    monkeypatch.setattr(
        "backend.app.modules.token_exchange.service.delegation_service.mission_roots",
        {},
    )

    with pytest.raises(HTTPException) as exc:
        token_exchange_service.exchange_token(
            parent_payload=payload,
            child_agent_id=child.id,
            requested_scope=["s3.read"],
        )

    assert exc.value.status_code == 403
    assert exc.value.detail == "Invalid mission actor chain"


def test_exchange_rejects_invalid_actor_chain_edge(exchange_setup, monkeypatch):
    from backend.app.modules.token_exchange.service import token_exchange_service

    parent, child, token = exchange_setup
    payload = mission_token_service.verify_token(token)

    payload["act"] = {
        "sub": f"agent:{child.id}",
        "act": {"sub": f"agent:{parent.id}"},
    }

    monkeypatch.setattr(
        "backend.app.modules.token_exchange.service.delegation_service.delegations",
        {},
    )

    with pytest.raises(HTTPException) as exc:
        token_exchange_service.exchange_token(
            parent_payload=payload,
            child_agent_id=parent.id,
            requested_scope=["s3.read"],
        )

    assert exc.value.status_code == 403
    assert exc.value.detail == "Invalid delegation chain"
