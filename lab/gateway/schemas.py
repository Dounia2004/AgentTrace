from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


GatewayMode = Literal["B0", "B1", "B2", "B3"]
GatewayAblation = Literal["none", "without_attenuation", "without_compiler"]
GatewayOutcome = Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]
ApprovalStatus = Literal["PENDING", "APPROVED", "REJECTED"]


class GatewayRequest(BaseModel):
    """Normalized context supplied by trusted AgentTrace adapters."""

    model_config = ConfigDict(extra="forbid")

    mode: GatewayMode
    ablation: GatewayAblation = "none"

    jwt_valid: bool = False
    mission_active: bool = False
    tool: str = Field(min_length=1)
    resource: str = Field(min_length=1)
    action: str = Field(min_length=1)

    static_permissions: list[str] = Field(default_factory=list)
    agent_permissions: list[str] = Field(default_factory=list)
    effective_permissions: list[str] = Field(default_factory=list)
    is_delegated: bool = False
    parent_permissions: list[str] = Field(default_factory=list)
    delegated_permissions: list[str] = Field(default_factory=list)

    intent_resources: list[str] = Field(default_factory=list)
    intent_actions: list[str] = Field(default_factory=list)

    delegation_depth: int = Field(default=0, ge=0)
    max_depth: int = Field(default=3, ge=0)

    approval_required: bool = False
    approval_status: ApprovalStatus | None = None
    sensitive_or_ambiguous: bool = False
    prompt_injection_detected: bool = False

    # Verdict from a dedicated B2 LLM guard, not from the intent proposer.
    llm_guard_allows: bool | None = None

    @field_validator("tool", "resource", "action", mode="before")
    @classmethod
    def validate_nonblank_fields(cls, value):
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Value must be a non-empty string")
        return value.strip()

    @field_validator(
        "static_permissions",
        "agent_permissions",
        "effective_permissions",
        "parent_permissions",
        "delegated_permissions",
        "intent_resources",
        "intent_actions",
    )
    @classmethod
    def validate_string_lists(cls, values):
        if any(not isinstance(value, str) or not value.strip() for value in values):
            raise ValueError("List values must be non-empty strings")
        if len(values) != len(set(values)):
            raise ValueError("Duplicate list values are not allowed")
        return values


class GatewayDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    outcome: GatewayOutcome
    rule_id: str | None = None
    reason: str
    evaluated_rules: list[str] = Field(default_factory=list)


class DelegationGatewayRequest(BaseModel):
    """Trusted context for evaluating a delegation creation."""

    model_config = ConfigDict(extra="forbid")

    mode: GatewayMode
    ablation: GatewayAblation = "none"

    jwt_valid: bool = False
    mission_active: bool = False

    parent_permissions: list[str] = Field(default_factory=list)
    child_permissions: list[str] = Field(default_factory=list)
    delegated_permissions: list[str] = Field(default_factory=list)

    delegation_depth: int = Field(default=0, ge=0)
    max_depth: int = Field(default=3, ge=0)

    @field_validator(
        "parent_permissions",
        "child_permissions",
        "delegated_permissions",
    )
    @classmethod
    def validate_permission_lists(cls, values):
        if any(not isinstance(value, str) or not value.strip() for value in values):
            raise ValueError("Permission values must be non-empty strings")
        if len(values) != len(set(values)):
            raise ValueError("Duplicate permission values are not allowed")
        return values
