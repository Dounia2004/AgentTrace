from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict


ApprovalStatus = Literal["PENDING", "APPROVED", "REJECTED"]


class ApprovalRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approval_id: str
    mission_id: str
    agent_id: str | None = None
    tool: str | None = None
    resource: str | None = None
    action: str | None = None
    user_request: str
    reason: str
    status: ApprovalStatus
    created_at: datetime
    resolved_at: datetime | None = None
    reviewer_id: str | None = None
    resolution_reason: str | None = None


class ApprovalAuditEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approval_id: str
    event: Literal["CREATED", "APPROVED", "REJECTED"]
    timestamp: datetime
    reviewer_id: str | None = None
    details: str


class ApprovalResolutionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    resolution_reason: str
