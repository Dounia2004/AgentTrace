
from pydantic import BaseModel, Field
from uuid import UUID, uuid4


class AgentCreate(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    owner: str = Field(min_length=2, max_length=100)
    allowed_tools: list[str] = Field(default_factory=list)


class AgentResponse(BaseModel):
    id: UUID
    name: str
    owner: str
    allowed_tools: list[str]
    is_active: bool
