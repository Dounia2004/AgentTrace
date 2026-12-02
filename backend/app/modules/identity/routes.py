
from uuid import UUID

from fastapi import APIRouter, HTTPException, status

from backend.app.modules.identity.schemas import (
    AgentCreate,
    AgentResponse,
)
from backend.app.modules.identity.service import agent_registry

router = APIRouter(prefix="/agents", tags=["Agent Identity"])


@router.post("/", response_model=AgentResponse, status_code=status.HTTP_201_CREATED)
def create_agent(data: AgentCreate):
    return agent_registry.create_agent(data)


@router.get("/", response_model=list[AgentResponse])
def list_agents():
    return list(agent_registry.agents.values())


@router.get("/{agent_id}", response_model=AgentResponse)
def get_agent(agent_id: UUID):
    agent = agent_registry.get_agent(agent_id)

    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Agent not found",
        )

    return agent
