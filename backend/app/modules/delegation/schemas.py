
from datetime import datetime, timezone
from uuid import UUID, uuid4

from pydantic import BaseModel, Field, field_validator


class DelegationCreate(BaseModel):
    parent_agent_id: UUID
    child_agent_id: UUID
    mission_id: str = Field(min_length=1, max_length=100)
    delegated_permissions: list[str] = Field(min_length=1)
    expires_at: datetime | None = None

    @field_validator("expires_at")
    @classmethod
    def validate_expiration(cls, value):
        if value is None:
            return value

        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Expiration date must include a timezone")

        if value <= datetime.now(timezone.utc):
            raise ValueError("Expiration date must be in the future")

        return value


class DelegationResponse(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    parent_agent_id: UUID
    child_agent_id: UUID
    mission_id: str
    delegated_permissions: list[str]
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    is_active: bool = True
    revoked_at: datetime | None = None
    revoked_by: UUID | None = None
    expires_at: datetime | None = None

    @field_validator("expires_at")
    @classmethod
    def validate_expiration_timezone(cls, value):
        if value is not None and (
            value.tzinfo is None or value.utcoffset() is None
        ):
            raise ValueError("Expiration date must include a timezone")

        return value
