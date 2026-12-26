from typing import Literal

from pydantic import BaseModel, Field


class MissionBootstrapRequest(BaseModel):
    mission_id: str = Field(min_length=1, max_length=100)
    agent_name: str = Field(min_length=2, max_length=100)
    owner: str = Field(min_length=2, max_length=100)
    allowed_tools: list[str] = Field(min_length=1)
    permissions: list[str] = Field(min_length=1)
    user_request: str = Field(min_length=10, max_length=2000)
    resources: list[str] = Field(min_length=1)
    actions: list[str] = Field(min_length=1)
    approval_id: str | None = Field(default=None, max_length=100)


class MissionBootstrapResponse(BaseModel):
    mission_id: str
    agent_id: str
    access_token: str
    token_type: str = "bearer"


class MissionBootstrapPendingResponse(BaseModel):
    mission_id: str
    status: Literal["REQUIRES_HUMAN_APPROVAL"] = "REQUIRES_HUMAN_APPROVAL"
    approval_id: str
    reasons: list[str]
