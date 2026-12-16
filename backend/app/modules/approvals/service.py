from datetime import datetime, timezone
from threading import RLock
from uuid import uuid4

from backend.app.modules.approvals.schemas import (
    ApprovalAuditEvent,
    ApprovalRecord,
)


class ApprovalNotFoundError(Exception):
    pass


class ApprovalAlreadyResolvedError(Exception):
    pass


class ApprovalRegistry:
    """Registre en mémoire des demandes d'approbation humaine."""

    def __init__(self):
        self._records: dict[str, ApprovalRecord] = {}
        self._audit_events: list[ApprovalAuditEvent] = []
        self._lock = RLock()

    def create(
        self,
        mission_id: str,
        user_request: str,
        reason: str,
        agent_id: str | None = None,
        tool: str | None = None,
        resource: str | None = None,
        action: str | None = None,
    ) -> ApprovalRecord:
        now = datetime.now(timezone.utc)

        record = ApprovalRecord(
            approval_id=str(uuid4()),
            mission_id=mission_id,
            agent_id=agent_id,
            tool=tool,
            resource=resource,
            action=action,
            user_request=user_request,
            reason=reason,
            status="PENDING",
            created_at=now,
        )

        with self._lock:
            self._records[record.approval_id] = record
            self._audit_events.append(
                ApprovalAuditEvent(
                    approval_id=record.approval_id,
                    event="CREATED",
                    timestamp=now,
                    details=reason,
                )
            )

        return record.model_copy(deep=True)

    def get(self, approval_id: str) -> ApprovalRecord:
        with self._lock:
            record = self._records.get(approval_id)

            if record is None:
                raise ApprovalNotFoundError(approval_id)

            return record.model_copy(deep=True)

    def list_all(self) -> list[ApprovalRecord]:
        with self._lock:
            return [
                record.model_copy(deep=True)
                for record in self._records.values()
            ]

    def resolve(
        self,
        approval_id: str,
        decision: str,
        reviewer_id: str,
        resolution_reason: str,
    ) -> ApprovalRecord:
        if decision not in {"APPROVED", "REJECTED"}:
            raise ValueError("Unsupported approval decision")

        if not resolution_reason.strip():
            raise ValueError("A resolution reason is required")

        now = datetime.now(timezone.utc)

        with self._lock:
            record = self._records.get(approval_id)

            if record is None:
                raise ApprovalNotFoundError(approval_id)

            if record.status != "PENDING":
                raise ApprovalAlreadyResolvedError(approval_id)

            resolved_record = record.model_copy(
                update={
                    "status": decision,
                    "resolved_at": now,
                    "reviewer_id": reviewer_id,
                    "resolution_reason": resolution_reason.strip(),
                },
                deep=True,
            )

            self._records[approval_id] = resolved_record

            self._audit_events.append(
                ApprovalAuditEvent(
                    approval_id=approval_id,
                    event=decision,
                    timestamp=now,
                    reviewer_id=reviewer_id,
                    details=resolution_reason.strip(),
                )
            )

            return resolved_record.model_copy(deep=True)

    def get_audit_events(self) -> list[ApprovalAuditEvent]:
        with self._lock:
            return [
                event.model_copy(deep=True)
                for event in self._audit_events
            ]


approval_registry = ApprovalRegistry()
