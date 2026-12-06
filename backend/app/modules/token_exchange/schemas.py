from pydantic import BaseModel, Field, field_validator


class TokenExchangeRequest(BaseModel):
    child_agent_id: str
    scope: list[str] = Field(min_length=1)
    constraints: dict | None = None

    @field_validator("scope")
    @classmethod
    def validate_scope(cls, value):
        if not all(isinstance(item, str) and item.strip() for item in value):
            raise ValueError("Scope must contain valid permissions")
        if len(value) != len(set(value)):
            raise ValueError("Scope cannot contain duplicates")
        return value


class TokenExchangeResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    issued_token_type: str = "urn:ietf:params:oauth:token-type:jwt"
