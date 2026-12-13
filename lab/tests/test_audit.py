from datetime import timezone

import pytest
from pydantic import ValidationError

from lab.audit.decisions import (
    DecisionAuditEvent,
    DecisionAuditStore,
    record_decision,
)


@pytest.fixture
def audit_store():
    return DecisionAuditStore()


def valid_event():
    return {
        "agent_id": "agent:test",
        "mission_id": "mission-test",
        "hop": 0,
        "mode": "B3",
        "tool": "read_resource",
        "resource": "rapport_public.txt",
        "action": "read",
        "outcome": "DENY",
        "rule_id": "R4",
        "reason": "The requested action is outside the compiled intent.",
        "evaluated_rules": ["R1", "R2", "R3", "R4"],
    }


def test_audit_event_records_gateway_decision(audit_store):
    event = DecisionAuditEvent(**valid_event())

    stored = audit_store.record(event)

    assert stored.outcome == "DENY"
    assert stored.rule_id == "R4"
    assert stored.agent_id == "agent:test"
    assert stored.mission_id == "mission-test"
    assert stored.hop == 0
    assert stored.tool == "read_resource"
    assert stored.resource == "rapport_public.txt"
    assert stored.action == "read"
    assert stored.evaluated_rules == ["R1", "R2", "R3", "R4"]
    assert stored.timestamp.tzinfo == timezone.utc


@pytest.mark.parametrize(
    "outcome",
    ["ALLOW", "DENY", "REQUIRE_APPROVAL"],
)
def test_audit_store_accepts_all_gateway_outcomes(audit_store, outcome):
    values = valid_event()
    values["outcome"] = outcome

    audit_store.record(DecisionAuditEvent(**values))

    assert audit_store.events[0]["outcome"] == outcome


def test_audit_store_serializes_events(audit_store):
    audit_store.record(DecisionAuditEvent(**valid_event()))

    event = audit_store.events[0]

    assert event["event_id"]
    assert event["timestamp"].endswith(("Z", "+00:00"))
    assert event["rule_id"] == "R4"


def test_audit_store_clear(audit_store):
    audit_store.record(DecisionAuditEvent(**valid_event()))

    audit_store.clear()

    assert audit_store.events == []


def test_audit_event_rejects_invalid_outcome():
    values = valid_event()
    values["outcome"] = "MAYBE"

    with pytest.raises(ValidationError):
        DecisionAuditEvent(**values)


def test_record_decision_uses_global_store():
    from lab.audit.decisions import decision_audit_store

    decision_audit_store.clear()
    event = record_decision(**valid_event())

    assert len(decision_audit_store.events) == 1
    assert decision_audit_store.events[0]["event_id"] == event.event_id

    decision_audit_store.clear()
