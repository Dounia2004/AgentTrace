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


import pytest
from fastapi.testclient import TestClient
from backend.app.main import app


@pytest.fixture
def identity_client(monkeypatch):
    registry = AgentRegistry()

    monkeypatch.setattr(
        "backend.app.modules.identity.routes.agent_registry",
        registry,
    )

    return TestClient(app), registry


def test_create_agent_http_returns_201(identity_client):
    client, registry = identity_client

    response = client.post(
        "/agents/",
        json={
            "name": "SOC Analyst",
            "owner": "Security Team",
            "allowed_tools": ["search_logs", "get_alerts"],
        },
    )

    assert response.status_code == 201
    assert response.json()["name"] == "SOC Analyst"
    assert response.json()["owner"] == "Security Team"
    assert len(registry.agents) == 1


def test_list_agents_http_returns_all_agents(identity_client):
    client, registry = identity_client

    registry.create_agent(
        AgentCreate(
            name="SOC Analyst",
            owner="Security Team",
            allowed_tools=["search_logs"],
        )
    )

    registry.create_agent(
        AgentCreate(
            name="Threat Hunter",
            owner="Blue Team",
            allowed_tools=["get_alerts"],
        )
    )

    response = client.get("/agents/")

    assert response.status_code == 200
    assert len(response.json()) == 2
    assert response.json()[0]["name"] == "SOC Analyst"
    assert response.json()[1]["name"] == "Threat Hunter"


def test_get_agent_http_returns_agent(identity_client):
    client, registry = identity_client

    agent = registry.create_agent(
        AgentCreate(
            name="Threat Hunter",
            owner="Blue Team",
            allowed_tools=["search_logs"],
        )
    )

    response = client.get(f"/agents/{agent.id}")

    assert response.status_code == 200
    assert response.json()["id"] == str(agent.id)
    assert response.json()["name"] == "Threat Hunter"


def test_get_unknown_agent_http_returns_404(identity_client):
    from uuid import uuid4

    client, _ = identity_client

    response = client.get(f"/agents/{uuid4()}")

    assert response.status_code == 404
    assert response.json()["detail"] == "Agent not found"
