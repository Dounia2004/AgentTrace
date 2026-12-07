from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class IntentCompileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_request: str = Field(min_length=10, max_length=2000)

    mode: Literal["llm", "deterministic"] = "llm"


class IntentCompileResponse(BaseModel):
    decision: Literal[
        "COMPILED",
        "REQUIRES_HUMAN_APPROVAL",
        "DENIED",
    ]

    mission_id: str
    constraints: dict
    reasons: list[str]
    approval_id: str | None = None
