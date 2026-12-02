from backend.app.modules.identity.schemas import AgentCreate
from backend.app.modules.identity.service import AgentRegistry


def test_create_agent():
    registry = AgentRegistry()

    data = AgentCreate(
        name="SOC Analyst",
        owner="Security Team",
        allowed_tools=["search_logs", "get_alerts"],
    )

    agent = registry.create_agent(data)

    assert agent.name == "SOC Analyst"
    assert agent.owner == "Security Team"
    assert agent.is_active is True
    assert agent.id is not None


def test_get_agent():
    registry = AgentRegistry()

    data = AgentCreate(
        name="Threat Hunter",
        owner="Blue Team",
        allowed_tools=["search_logs"],
    )

    created_agent = registry.create_agent(data)
    retrieved_agent = registry.get_agent(created_agent.id)

    assert retrieved_agent is not None
    assert retrieved_agent.id == created_agent.id


def test_get_unknown_agent():
    from uuid import uuid4

    registry = AgentRegistry()

    result = registry.get_agent(uuid4())

    assert result is None
