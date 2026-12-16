import pytest

from backend.app.modules.approvals.service import (
    ApprovalAlreadyResolvedError,
    ApprovalNotFoundError,
    ApprovalRegistry,
)


@pytest.fixture
def registry():
    return ApprovalRegistry()


@pytest.fixture
def pending_approval(registry):
    return registry.create(
        mission_id="mission-test",
        user_request="Read the finance report",
        reason="The request requires human clarification",
    )


def test_create_approval_starts_as_pending(registry, pending_approval):
    assert pending_approval.approval_id
    assert pending_approval.mission_id == "mission-test"
    assert pending_approval.status == "PENDING"
    assert pending_approval.resolved_at is None

    events = registry.get_audit_events()
    assert len(events) == 1
    assert events[0].event == "CREATED"


def test_get_approval(registry, pending_approval):
    result = registry.get(pending_approval.approval_id)

    assert result.approval_id == pending_approval.approval_id
    assert result.status == "PENDING"


def test_list_approvals(registry, pending_approval):
    results = registry.list_all()

    assert len(results) == 1
    assert results[0].approval_id == pending_approval.approval_id


def test_approve_pending_request(registry, pending_approval):
    result = registry.resolve(
        approval_id=pending_approval.approval_id,
        decision="APPROVED",
        reviewer_id="configured-human-reviewer",
        resolution_reason="The request was clarified and accepted",
    )

    assert result.status == "APPROVED"
    assert result.reviewer_id == "configured-human-reviewer"
    assert result.resolved_at is not None

    events = registry.get_audit_events()
    assert [event.event for event in events] == ["CREATED", "APPROVED"]


def test_reject_pending_request(registry, pending_approval):
    result = registry.resolve(
        approval_id=pending_approval.approval_id,
        decision="REJECTED",
        reviewer_id="configured-human-reviewer",
        resolution_reason="The requested operation is not permitted",
    )

    assert result.status == "REJECTED"
    assert result.resolution_reason == (
        "The requested operation is not permitted"
    )


def test_unknown_approval_raises_not_found(registry):
    with pytest.raises(ApprovalNotFoundError):
        registry.get("unknown-id")


def test_cannot_resolve_approval_twice(registry, pending_approval):
    registry.resolve(
        approval_id=pending_approval.approval_id,
        decision="APPROVED",
        reviewer_id="configured-human-reviewer",
        resolution_reason="Accepted",
    )

    with pytest.raises(ApprovalAlreadyResolvedError):
        registry.resolve(
            approval_id=pending_approval.approval_id,
            decision="REJECTED",
            reviewer_id="configured-human-reviewer",
            resolution_reason="Second decision",
        )


def test_resolution_requires_a_reason(registry, pending_approval):
    with pytest.raises(ValueError):
        registry.resolve(
            approval_id=pending_approval.approval_id,
            decision="APPROVED",
            reviewer_id="configured-human-reviewer",
            resolution_reason="   ",
        )


def test_invalid_decision_is_rejected(registry, pending_approval):
    with pytest.raises(ValueError):
        registry.resolve(
            approval_id=pending_approval.approval_id,
            decision="PENDING",
            reviewer_id="configured-human-reviewer",
            resolution_reason="Invalid decision",
        )


def test_resolving_unknown_approval_raises_not_found(registry):
    with pytest.raises(ApprovalNotFoundError):
        registry.resolve(
            approval_id="unknown-id",
            decision="APPROVED",
            reviewer_id="configured-human-reviewer",
            resolution_reason="Reviewed",
        )


def test_approval_stores_exact_mcp_operation(registry):
    approval = registry.create(
        mission_id="mission-mcp",
        user_request="Read the public report",
        reason="Human approval required",
        agent_id="agent:123",
        tool="read_resource",
        resource="rapport_public.txt",
        action="read",
    )

    stored = registry.get(approval.approval_id)

    assert stored.mission_id == "mission-mcp"
    assert stored.agent_id == "agent:123"
    assert stored.tool == "read_resource"
    assert stored.resource == "rapport_public.txt"
    assert stored.action == "read"
    assert stored.status == "PENDING"


def test_legacy_approval_has_no_mcp_operation(registry):
    approval = registry.create(
        mission_id="mission-legacy",
        user_request="Read the finance report",
        reason="Human approval required",
    )

    assert approval.agent_id is None
    assert approval.tool is None
    assert approval.resource is None
    assert approval.action is None
