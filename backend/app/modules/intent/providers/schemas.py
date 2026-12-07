from pydantic import BaseModel, ConfigDict, Field, field_validator


class IntentProposal(BaseModel):
    """Proposition structurée du LLM, jamais une décision de sécurité."""

    model_config = ConfigDict(extra="forbid", strict=True)

    scope: list[str] = Field(default_factory=list)
    resources: list[str] = Field(default_factory=list)
    actions: list[str] = Field(default_factory=list)

    ambiguous: bool = False
    ambiguity_reason: str = ""

    @field_validator("scope", "resources", "actions")
    @classmethod
    def validate_values(cls, values):
        if not all(
            isinstance(value, str) and value.strip()
            for value in values
        ):
            raise ValueError("Values must be non-empty strings")

        if len(values) != len(set(values)):
            raise ValueError("Duplicate values are not allowed")

        return values

    @field_validator("ambiguity_reason")
    @classmethod
    def validate_reason(cls, value):
        if not isinstance(value, str):
            raise ValueError("Invalid ambiguity reason")
        return value.strip()
