
from uuid import UUID, uuid4

from backend.app.modules.identity.schemas import (
    AgentCreate,
    AgentResponse,
)


class AgentRegistry:
    def __init__(self):
        self.agents: dict[UUID, AgentResponse] = {}

    def create_agent(self, data: AgentCreate) -> AgentResponse:
        agent = AgentResponse(
            id=uuid4(),
            name=data.name,
            owner=data.owner,
            allowed_tools=data.allowed_tools,
            is_active=True,
        )

        self.agents[agent.id] = agent
        return agent

    def get_agent(self, agent_id: UUID) -> AgentResponse | None:
        return self.agents.get(agent_id)


agent_registry = AgentRegistry()
