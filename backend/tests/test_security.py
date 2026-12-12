from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials

from backend.app.core.security import get_current_mission
from backend.app.modules.identity.schemas import AgentCreate
from backend.app.modules.identity.service import AgentRegistry


def make_payload(agent_id):
    return {
        "iss": "agenttrace-idp",
        "sub": "user:local-dev",
        "act": {"sub": f"agent:{agent_id}"},
        "mission_id": "mission-001",
        "scope": ["search_logs"],
        "constraints": {
            "resources": [],
            "actions": [],
            "max_depth": 3,
        },
    }


def make_credentials():
    return HTTPAuthorizationCredentials(
        scheme="Bearer",
        credentials="valid-token",
    )


def test_invalid_token_returns_401(monkeypatch):
    monkeypatch.setattr(
        "backend.app.core.security.mission_token_service.verify_token",
        lambda token: (_ for _ in ()).throw(ValueError("Invalid token")),
    )

    credentials = HTTPAuthorizationCredentials(
        scheme="Bearer",
        credentials="invalid-token",
    )

    with pytest.raises(HTTPException) as exc:
        get_current_mission(credentials)

    assert exc.value.status_code == 401
    assert exc.value.detail == "Invalid or expired mission token"


def test_unknown_agent_returns_403(monkeypatch):
    registry = AgentRegistry()
    agent_id = uuid4()

    monkeypatch.setattr(
        "backend.app.core.security.agent_registry",
        registry,
    )

    monkeypatch.setattr(
        "backend.app.core.security.mission_token_service.verify_token",
        lambda token: make_payload(agent_id),
    )

    with pytest.raises(HTTPException) as exc:
        get_current_mission(make_credentials())

    assert exc.value.status_code == 403
    assert exc.value.detail == "Unknown or inactive agent"


def test_inactive_agent_returns_403(monkeypatch):
    registry = AgentRegistry()

    agent = registry.create_agent(
        AgentCreate(
            name="Inactive Agent",
            owner="Security Team",
            allowed_tools=["search_logs"],
        )
    )
    agent.is_active = False

    monkeypatch.setattr(
        "backend.app.core.security.agent_registry",
        registry,
    )

    monkeypatch.setattr(
        "backend.app.core.security.mission_token_service.verify_token",
        lambda token: make_payload(agent.id),
    )

    with pytest.raises(HTTPException) as exc:
        get_current_mission(make_credentials())

    assert exc.value.status_code == 403
    assert exc.value.detail == "Unknown or inactive agent"


def test_active_agent_returns_payload(monkeypatch):
    registry = AgentRegistry()

    agent = registry.create_agent(
        AgentCreate(
            name="Active Agent",
            owner="Security Team",
            allowed_tools=["search_logs"],
        )
    )

    payload = make_payload(agent.id)
    monkeypatch.setattr(
        "backend.app.core.security.delegation_service.mission_roots",
        {"mission-001": agent.id},
    )
    monkeypatch.setattr(
        "backend.app.core.security.delegation_service.is_mission_active",
        lambda mission_id: True,
    )

    monkeypatch.setattr(
        "backend.app.core.security.agent_registry",
        registry,
    )

    monkeypatch.setattr(
        "backend.app.core.security.mission_token_service.verify_token",
        lambda token: payload,
    )

    result = get_current_mission(make_credentials())

    assert result == payload


def test_revoked_delegation_rejects_child_token(monkeypatch):
    from backend.app.modules.delegation.schemas import DelegationCreate
    from backend.app.modules.delegation.service import DelegationService

    registry = AgentRegistry()
    parent = registry.create_agent(
        AgentCreate(
            name="Parent",
            owner="Security Team",
            allowed_tools=["search_logs"],
        )
    )
    child = registry.create_agent(
        AgentCreate(
            name="Child",
            owner="Security Team",
            allowed_tools=["search_logs"],
        )
    )

    service = DelegationService()
    monkeypatch.setattr("backend.app.modules.delegation.service.agent_registry", registry)
    mission_id = "mission-001"
    service.register_mission_root(mission_id, parent.id)

    delegation = service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id=mission_id,
            delegated_permissions=["search_logs"],
        )
    )

    service.revoke_delegation(delegation.id, parent.id)

    payload = make_payload(child.id)
    payload["act"]["act"] = {"sub": f"agent:{parent.id}"}

    monkeypatch.setattr(
        "backend.app.core.security.agent_registry", registry
    )
    monkeypatch.setattr(
        "backend.app.core.security.delegation_service", service
    )
    monkeypatch.setattr(
        "backend.app.core.security.mission_token_service.verify_token",
        lambda token: payload,
    )

    with pytest.raises(HTTPException) as exc:
        get_current_mission(make_credentials())

    assert exc.value.status_code == 403
    assert exc.value.detail == "Invalid or revoked delegation chain"


def test_inactive_parent_rejects_child_token(monkeypatch):
    from backend.app.modules.delegation.schemas import DelegationCreate
    from backend.app.modules.delegation.service import DelegationService

    registry = AgentRegistry()
    parent = registry.create_agent(
        AgentCreate(
            name="Parent",
            owner="Security Team",
            allowed_tools=["search_logs"],
        )
    )
    child = registry.create_agent(
        AgentCreate(
            name="Child",
            owner="Security Team",
            allowed_tools=["search_logs"],
        )
    )

    service = DelegationService()
    monkeypatch.setattr(
        "backend.app.modules.delegation.service.agent_registry",
        registry,
    )

    service.register_mission_root("mission-001", parent.id)
    service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-001",
            delegated_permissions=["search_logs"],
        )
    )

    parent.is_active = False

    payload = make_payload(child.id)
    payload["act"]["act"] = {"sub": f"agent:{parent.id}"}

    monkeypatch.setattr(
        "backend.app.core.security.agent_registry", registry
    )
    monkeypatch.setattr(
        "backend.app.core.security.delegation_service", service
    )
    monkeypatch.setattr(
        "backend.app.core.security.mission_token_service.verify_token",
        lambda token: payload,
    )

    with pytest.raises(HTTPException) as exc:
        get_current_mission(make_credentials())

    assert exc.value.status_code == 403
    assert exc.value.detail == "Unknown or inactive agent"


def test_invalid_actor_identity_returns_401(monkeypatch):
    payload = make_payload(uuid4())
    payload["act"]["sub"] = "invalid-agent-format"

    monkeypatch.setattr(
        "backend.app.core.security.mission_token_service.verify_token",
        lambda token: payload,
    )

    with pytest.raises(HTTPException) as exc:
        get_current_mission(make_credentials())

    assert exc.value.status_code == 401
    assert exc.value.detail == "Invalid or expired mission token"


def test_duplicate_actor_chain_returns_401(monkeypatch):
    agent_id = uuid4()
    payload = make_payload(agent_id)
    payload["act"]["act"] = {"sub": f"agent:{agent_id}"}

    monkeypatch.setattr(
        "backend.app.core.security.mission_token_service.verify_token",
        lambda token: payload,
    )

    with pytest.raises(HTTPException) as exc:
        get_current_mission(make_credentials())

    assert exc.value.status_code == 401
    assert exc.value.detail == "Invalid or expired mission token"



def test_ended_mission_rejects_valid_agent_token(monkeypatch):
    registry = AgentRegistry()
    agent = registry.create_agent(
        AgentCreate(
            name="Active Agent",
            owner="Security Team",
            allowed_tools=["search_logs"],
        )
    )

    payload = make_payload(agent.id)

    monkeypatch.setattr(
        "backend.app.core.security.agent_registry",
        registry,
    )
    monkeypatch.setattr(
        "backend.app.core.security.mission_token_service.verify_token",
        lambda token: payload,
    )
    monkeypatch.setattr(
        "backend.app.core.security.delegation_service.mission_roots",
        {"mission-001": agent.id},
    )
    monkeypatch.setattr(
        "backend.app.core.security.delegation_service.is_mission_active",
        lambda mission_id: False,
    )

    with pytest.raises(HTTPException) as exc:
        get_current_mission(make_credentials())

    assert exc.value.status_code == 403
    assert exc.value.detail == "Mission is not active"


def test_expired_delegation_emits_detection_event(monkeypatch):
    from datetime import datetime, timedelta, timezone

    from backend.app.modules.delegation.schemas import DelegationCreate
    from backend.app.modules.delegation.service import DelegationService
    from lab.detection.events import detection_event_store

    detection_event_store.clear()

    registry = AgentRegistry()
    parent = registry.create_agent(
        AgentCreate(
            name="Parent",
            owner="Security Team",
            allowed_tools=["search_logs"],
        )
    )
    child = registry.create_agent(
        AgentCreate(
            name="Child",
            owner="Security Team",
            allowed_tools=["search_logs"],
        )
    )

    service = DelegationService()
    monkeypatch.setattr(
        "backend.app.modules.delegation.service.agent_registry",
        registry,
    )

    mission_id = "mission-001"
    service.register_mission_root(mission_id, parent.id)

    delegation = service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id=mission_id,
            delegated_permissions=["search_logs"],
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        )
    )

    # Simule une délégation qui a expiré depuis une heure.
    delegation.expires_at = datetime.now(timezone.utc) - timedelta(hours=1)

    payload = make_payload(child.id)
    payload["act"]["act"] = {"sub": f"agent:{parent.id}"}

    monkeypatch.setattr(
        "backend.app.core.security.agent_registry",
        registry,
    )
    monkeypatch.setattr(
        "backend.app.core.security.delegation_service",
        service,
    )
    monkeypatch.setattr(
        "backend.app.core.security.mission_token_service.verify_token",
        lambda token: payload,
    )

    with pytest.raises(HTTPException) as exc:
        get_current_mission(make_credentials())

    assert exc.value.status_code == 403
    assert exc.value.detail == "Invalid or revoked delegation chain"

    events = detection_event_store.events
    assert len(events) == 1

    event = events[0]
    assert event["event_type"] == "expired_permission_reuse"
    assert event["event_outcome"] == "blocked"
    assert event["agent_id"] == str(child.id)
    assert event["mission_id"] == mission_id
    assert event["reason_code"] == "EXPIRED_DELEGATION_REUSED"
    assert event["source"] == "token_validation"
    assert event["delegation_id"] == str(delegation.id)
    assert event["granted_permissions"] == ["search_logs"]

    detection_event_store.clear()


def test_revoked_delegation_does_not_emit_expired_reuse_event(monkeypatch):
    from backend.app.modules.delegation.schemas import DelegationCreate
    from backend.app.modules.delegation.service import DelegationService
    from lab.detection.events import detection_event_store

    detection_event_store.clear()

    registry = AgentRegistry()
    parent = registry.create_agent(
        AgentCreate(
            name="Parent",
            owner="Security Team",
            allowed_tools=["search_logs"],
        )
    )
    child = registry.create_agent(
        AgentCreate(
            name="Child",
            owner="Security Team",
            allowed_tools=["search_logs"],
        )
    )

    service = DelegationService()
    monkeypatch.setattr(
        "backend.app.modules.delegation.service.agent_registry",
        registry,
    )

    mission_id = "mission-001"
    service.register_mission_root(mission_id, parent.id)

    delegation = service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id=mission_id,
            delegated_permissions=["search_logs"],
        )
    )
    service.revoke_delegation(delegation.id, parent.id)

    payload = make_payload(child.id)
    payload["act"]["act"] = {"sub": f"agent:{parent.id}"}

    monkeypatch.setattr(
        "backend.app.core.security.agent_registry",
        registry,
    )
    monkeypatch.setattr(
        "backend.app.core.security.delegation_service",
        service,
    )
    monkeypatch.setattr(
        "backend.app.core.security.mission_token_service.verify_token",
        lambda token: payload,
    )

    with pytest.raises(HTTPException) as exc:
        get_current_mission(make_credentials())

    assert exc.value.status_code == 403
    assert detection_event_store.events == []


def test_expired_jwt_does_not_emit_expired_delegation_event(monkeypatch):
    from lab.detection.events import detection_event_store

    detection_event_store.clear()

    monkeypatch.setattr(
        "backend.app.core.security.mission_token_service.verify_token",
        lambda token: (_ for _ in ()).throw(
            ValueError("Invalid or expired mission token")
        ),
    )

    with pytest.raises(HTTPException) as exc:
        get_current_mission(make_credentials())

    assert exc.value.status_code == 401
    assert exc.value.detail == "Invalid or expired mission token"
    assert detection_event_store.events == []

    detection_event_store.clear()
