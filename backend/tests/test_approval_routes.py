import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.core.config import settings
from backend.app.modules.approvals.service import approval_registry


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def human_headers():
    return {
        "X-Human-Approval-Token": settings.HUMAN_APPROVAL_TOKEN
    }


@pytest.fixture
def pending_request():
    return approval_registry.create(
        mission_id="api-test-mission",
        user_request="Read the finance report",
        reason="Human clarification required",
    )


def test_approval_list_rejects_missing_human_token(client):
    response = client.get("/approvals/")

    assert response.status_code == 401


def test_approval_list_rejects_invalid_human_token(client):
    response = client.get(
        "/approvals/",
        headers={"X-Human-Approval-Token": "invalid"},
    )

    assert response.status_code == 401


def test_agent_jwt_alone_cannot_access_approvals(client):
    response = client.get(
        "/approvals/",
        headers={"Authorization": "Bearer invalid-agent-token"},
    )

    assert response.status_code == 401


def test_human_can_list_approvals(client, human_headers, pending_request):
    response = client.get("/approvals/", headers=human_headers)

    assert response.status_code == 200
    ids = [item["approval_id"] for item in response.json()]
    assert pending_request.approval_id in ids


def test_human_can_get_approval(
    client, human_headers, pending_request
):
    response = client.get(
        f"/approvals/{pending_request.approval_id}",
        headers=human_headers,
    )

    assert response.status_code == 200
    assert response.json()["status"] == "PENDING"


def test_unknown_approval_returns_404(client, human_headers):
    response = client.get(
        "/approvals/unknown-id",
        headers=human_headers,
    )

    assert response.status_code == 404


def test_human_can_approve_request(
    client, human_headers, pending_request
):
    response = client.post(
        f"/approvals/{pending_request.approval_id}/approve",
        headers=human_headers,
        json={"resolution_reason": "Reviewed and accepted"},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "APPROVED"
    assert response.json()["reviewer_id"] == "configured-human-reviewer"


def test_human_can_reject_request(
    client, human_headers, pending_request
):
    response = client.post(
        f"/approvals/{pending_request.approval_id}/reject",
        headers=human_headers,
        json={"resolution_reason": "Not authorized"},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "REJECTED"


def test_cannot_resolve_request_twice(
    client, human_headers, pending_request
):
    url = f"/approvals/{pending_request.approval_id}/approve"
    payload = {"resolution_reason": "Accepted"}

    first = client.post(url, headers=human_headers, json=payload)
    second = client.post(url, headers=human_headers, json=payload)

    assert first.status_code == 200
    assert second.status_code == 409


def test_approval_requires_resolution_reason(
    client, human_headers, pending_request
):
    response = client.post(
        f"/approvals/{pending_request.approval_id}/approve",
        headers=human_headers,
        json={"resolution_reason": "   "},
    )

    assert response.status_code == 422


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_resolving_unknown_approval_returns_404(
    client, human_headers, decision
):
    response = client.post(
        f"/approvals/unknown-id/{decision}",
        headers=human_headers,
        json={"resolution_reason": "Reviewed"},
    )

    assert response.status_code == 404


def test_reject_requires_resolution_reason(
    client, human_headers, pending_request
):
    response = client.post(
        f"/approvals/{pending_request.approval_id}/reject",
        headers=human_headers,
        json={"resolution_reason": "   "},
    )

    assert response.status_code == 422


def test_cannot_reject_request_twice(
    client, human_headers, pending_request
):
    url = f"/approvals/{pending_request.approval_id}/reject"
    payload = {"resolution_reason": "Not authorized"}

    first = client.post(url, headers=human_headers, json=payload)
    second = client.post(url, headers=human_headers, json=payload)

    assert first.status_code == 200
    assert second.status_code == 409
