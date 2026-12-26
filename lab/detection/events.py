"""Normalized security detection events for AgentTrace EF-09."""

from datetime import datetime, timezone
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from lab.audit.persistence import persist_detection


DetectionType = Literal[
    "excessive_permissions",
    "unauthorized_access",
    "delegation_escalation",
    "prompt_injection",
    "expired_permission_reuse",
]


class DetectionEvent(BaseModel):
    """Structured security event consumed by AgentTrace Sigma rules."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    event_dataset: Literal["agenttrace.security"] = "agenttrace.security"
    event_type: DetectionType
    event_outcome: Literal["detected", "blocked", "allowed"]
    agent_id: str
    mission_id: str
    reason_code: str

    resource: str | None = None
    requested_permissions: list[str] = Field(default_factory=list)
    granted_permissions: list[str] = Field(default_factory=list)
    delegation_id: str | None = None
    source: Literal[
        "delegation_service",
        "mcp_gateway",
        "intent_compiler",
        "document_inspection",
        "token_validation",
    ] | None = None
    injection_type: Literal["direct", "indirect"] | None = None
    trace_id: str | None = None
    span_id: str | None = None


class DetectionEventStore:
    """In-memory event store, isolated from CloudTrail resource audit logs."""

    def __init__(self):
        self._events: list[DetectionEvent] = []

    def emit(self, event: DetectionEvent) -> DetectionEvent:
        persist_detection(event.model_dump(mode="json"))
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


detection_event_store = DetectionEventStore()


def emit_detection_event(**values) -> DetectionEvent:
    """Validate and store one normalized security detection event."""
    event = DetectionEvent(**values)
    return detection_event_store.emit(event)
