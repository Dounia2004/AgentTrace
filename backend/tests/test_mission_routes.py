import uuid

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.core.config import settings
from backend.app.modules.missions import routes
from backend.app.modules.approvals import routes as approvals_routes
from backend.app.modules.approvals.service import ApprovalRegistry
from backend.app.modules.identity.service import AgentRegistry
from backend.app.modules.delegation.service import DelegationService
from backend.app.modules.delegation import service as delegation_service_module
from backend.app.core import security as security_module


@pytest.fixture
def client(monkeypatch):
    agents = AgentRegistry()
    delegations = DelegationService()
    approvals = ApprovalRegistry()

    monkeypatch.setattr(routes, "agent_registry", agents)
    monkeypatch.setattr(delegation_service_module, "agent_registry", agents)
    monkeypatch.setattr(security_module, "agent_registry", agents)
    monkeypatch.setattr(security_module, "delegation_service", delegations)
    monkeypatch.setattr(routes, "delegation_service", delegations)
    monkeypatch.setattr(routes, "approval_registry", approvals)
    monkeypatch.setattr(approvals_routes, "approval_registry", approvals)

    return TestClient(app), agents, delegations, approvals


@pytest.fixture
def payload():
    return {
        "mission_id": f"mission-{uuid.uuid4()}",
        "agent_name": "forensic-root",
        "owner": "local-dev",
        "allowed_tools": ["s3.read", "s3.list"],
        "permissions": ["s3.read"],
        "user_request": "Read the finance report",
        "resources": ["finance_report.txt"],
        "actions": ["read"],
    }


@pytest.fixture
def human_headers():
    return {
        "X-Human-Approval-Token": settings.HUMAN_APPROVAL_TOKEN
    }


def test_bootstrap_rejects_missing_human_token(client, payload):
    response = client[0].post("/missions/bootstrap", json=payload)

    assert response.status_code == 401
    assert client[1].agents == {}
    assert payload["mission_id"] not in client[2].mission_roots


def test_bootstrap_rejects_invalid_human_token(client, payload):
    response = client[0].post(
        "/missions/bootstrap",
        json=payload,
        headers={"X-Human-Approval-Token": "invalid"},
    )

    assert response.status_code == 401
    assert client[1].agents == {}


def test_bootstrap_creates_agent_mission_and_token(
    client, payload, human_headers
):
    response = client[0].post(
        "/missions/bootstrap",
        json=payload,
        headers=human_headers,
    )

    assert response.status_code == 201
    result = response.json()

    assert result["mission_id"] == payload["mission_id"]
    assert result["agent_id"]
    assert result["access_token"]
    assert result["token_type"] == "bearer"

    assert len(client[1].agents) == 1
    assert client[2].is_mission_active(payload["mission_id"])


def test_bootstrap_rejects_duplicate_mission(
    client, payload, human_headers
):
    first = client[0].post(
        "/missions/bootstrap", json=payload, headers=human_headers
    )
    second = client[0].post(
        "/missions/bootstrap", json=payload, headers=human_headers
    )

    assert first.status_code == 201
    assert second.status_code == 409
    assert len(client[1].agents) == 1


def test_bootstrap_rejects_permissions_outside_allowed_tools(
    client, payload, human_headers
):
    payload["permissions"] = ["s3.read", "s3.delete"]

    response = client[0].post(
        "/missions/bootstrap",
        json=payload,
        headers=human_headers,
    )

    assert response.status_code == 403
    assert client[1].agents == {}
    assert payload["mission_id"] not in client[2].mission_roots


def test_bootstrap_token_is_accepted_by_authentication(
    client, payload, human_headers
):
    response = client[0].post(
        "/missions/bootstrap",
        json=payload,
        headers=human_headers,
    )

    assert response.status_code == 201

    token = response.json()["access_token"]
    claims = security_module.validate_mission_token(token)

    assert claims["mission_id"] == payload["mission_id"]


def test_bootstrap_token_contains_compiled_constraints(
    client, payload, human_headers
):
    response = client[0].post(
        "/missions/bootstrap", json=payload, headers=human_headers
    )

    assert response.status_code == 201
    claims = security_module.validate_mission_token(
        response.json()["access_token"]
    )
    assert claims["constraints"]["resources"] == ["finance_report.txt"]
    assert claims["constraints"]["actions"] == ["read"]


def test_bootstrap_defers_ambiguous_request_to_human_approval(
    client, payload, human_headers
):
    payload["user_request"] = "Delete the finance report"

    response = client[0].post(
        "/missions/bootstrap", json=payload, headers=human_headers
    )

    assert response.status_code == 202
    result = response.json()
    assert result["status"] == "REQUIRES_HUMAN_APPROVAL"
    assert result["mission_id"] == payload["mission_id"]
    assert result["approval_id"]

    approval = client[3].get(result["approval_id"])
    assert approval.status == "PENDING"
    assert approval.mission_id == payload["mission_id"]
    assert approval.user_request == payload["user_request"]
    assert approval.reason

    assert client[1].agents == {}
    assert payload["mission_id"] not in client[2].mission_roots


def test_bootstrap_issues_token_after_human_approval(
    client, payload, human_headers
):
    payload["user_request"] = "Delete the finance report"

    pending = client[0].post(
        "/missions/bootstrap", json=payload, headers=human_headers
    )
    assert pending.status_code == 202
    approval_id = pending.json()["approval_id"]

    still_pending = client[0].post(
        "/missions/bootstrap",
        json={**payload, "approval_id": approval_id},
        headers=human_headers,
    )
    assert still_pending.status_code == 409
    assert client[1].agents == {}

    approve = client[0].post(
        f"/approvals/{approval_id}/approve",
        json={"resolution_reason": "Request reviewed and validated by human"},
        headers=human_headers,
    )
    assert approve.status_code == 200
    assert approve.json()["status"] == "APPROVED"

    response = client[0].post(
        "/missions/bootstrap",
        json={**payload, "approval_id": approval_id},
        headers=human_headers,
    )

    assert response.status_code == 201
    result = response.json()
    assert result["mission_id"] == payload["mission_id"]
    assert result["agent_id"]
    assert result["access_token"]

    claims = security_module.validate_mission_token(result["access_token"])
    assert claims["mission_id"] == payload["mission_id"]
    assert claims["scope"] == sorted(payload["permissions"])
    assert claims["constraints"]["resources"] == payload["resources"]
    assert claims["constraints"]["actions"] == payload["actions"]
    assert claims["sub"] == "user:configured-human-reviewer"

    assert len(client[1].agents) == 1
    assert client[2].is_mission_active(payload["mission_id"])


def test_bootstrap_rejects_mission_refused_by_human(
    client, payload, human_headers
):
    payload["user_request"] = "Delete the finance report"

    pending = client[0].post(
        "/missions/bootstrap", json=payload, headers=human_headers
    )
    approval_id = pending.json()["approval_id"]

    reject = client[0].post(
        f"/approvals/{approval_id}/reject",
        json={"resolution_reason": "Deletion is not permitted for this mission"},
        headers=human_headers,
    )
    assert reject.status_code == 200
    assert reject.json()["status"] == "REJECTED"

    response = client[0].post(
        "/missions/bootstrap",
        json={**payload, "approval_id": approval_id},
        headers=human_headers,
    )

    assert response.status_code == 403
    assert client[1].agents == {}
    assert payload["mission_id"] not in client[2].mission_roots


def test_bootstrap_rejects_unknown_or_mismatched_approval(
    client, payload, human_headers
):
    payload["user_request"] = "Delete the finance report"

    unknown = client[0].post(
        "/missions/bootstrap",
        json={**payload, "approval_id": "unknown-approval"},
        headers=human_headers,
    )
    assert unknown.status_code == 404

    pending = client[0].post(
        "/missions/bootstrap", json=payload, headers=human_headers
    )
    approval_id = pending.json()["approval_id"]
    client[0].post(
        f"/approvals/{approval_id}/approve",
        json={"resolution_reason": "Approved"},
        headers=human_headers,
    )

    other_mission = {
        **payload,
        "mission_id": f"mission-{uuid.uuid4()}",
        "approval_id": approval_id,
    }
    mismatched = client[0].post(
        "/missions/bootstrap",
        json=other_mission,
        headers=human_headers,
    )
    assert mismatched.status_code == 403
    assert client[1].agents == {}
