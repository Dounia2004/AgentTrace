"""Structured gateway decision audit events for AgentTrace EF-08."""

from datetime import datetime, timezone
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from lab.audit.persistence import persist_decision


class DecisionAuditEvent(BaseModel):
    """One auditable authorization decision."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    agent_id: str | None = None
    mission_id: str | None = None
    hop: int | None = Field(default=None, ge=0)

    mode: Literal["B0", "B1", "B2", "B3"]
    tool: str
    resource: str
    action: str

    outcome: Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]
    rule_id: str | None = None
    reason: str
    evaluated_rules: list[str] = Field(default_factory=list)

    agent_permissions: list[str] = Field(default_factory=list)
    effective_permissions: list[str] = Field(default_factory=list)
    parent_permissions: list[str] = Field(default_factory=list)
    delegated_permissions: list[str] = Field(default_factory=list)
    intent_resources: list[str] = Field(default_factory=list)
    intent_actions: list[str] = Field(default_factory=list)
    required_permissions: list[str] = Field(default_factory=list)
    missing_permissions: list[str] = Field(default_factory=list)
    approval_status: str | None = None
    approval_required: bool = False
    is_delegated: bool = False
    delegation_depth: int | None = None
    max_depth: int | None = None
    chain_valid: bool | None = None


class DecisionAuditStore:
    """In-memory store for gateway authorization decisions."""

    def __init__(self):
        self._events: list[DecisionAuditEvent] = []

    def record(self, event: DecisionAuditEvent) -> DecisionAuditEvent:
        persist_decision(event.model_dump(mode="json"))
        self._events.append(event)
        return event

    @property
    def events(self) -> list[dict]:
        return [
            event.model_dump(mode="json")
            for event in self._events
        ]

    def clear(self) -> None:
        self._events.clear()


decision_audit_store = DecisionAuditStore()


def record_decision(**values) -> DecisionAuditEvent:
    """Validate and store one gateway decision audit event."""
    event = DecisionAuditEvent(**values)
    return decision_audit_store.record(event)
