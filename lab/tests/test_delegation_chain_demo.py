import pytest
from fastapi.testclient import TestClient

from backend.app.core import security as security_module
from backend.app.core.config import settings
from backend.app.main import app
from backend.app.modules.delegation import routes as delegation_routes_module
from backend.app.modules.delegation import service as delegation_service_module
from backend.app.modules.delegation.service import DelegationService
from backend.app.modules.identity.service import AgentRegistry
from backend.app.modules.token_exchange import service as exchange_service_module
from lab.forensics import routes as forensic_routes_module
from lab.forensics import service as forensic_service_module
from lab.mcp_tools import server as mcp_server_module


client = TestClient(app)


@pytest.fixture
def isolated_demo(monkeypatch):
    agents = AgentRegistry()
    delegations = DelegationService()

    monkeypatch.setattr(forensic_routes_module, "agent_registry", agents)
    monkeypatch.setattr(forensic_routes_module, "delegation_service", delegations)
    monkeypatch.setattr(forensic_service_module, "delegation_service", delegations)
    monkeypatch.setattr(delegation_service_module, "agent_registry", agents)
    monkeypatch.setattr(delegation_routes_module, "delegation_service", delegations)
    monkeypatch.setattr(exchange_service_module, "agent_registry", agents)
    monkeypatch.setattr(exchange_service_module, "delegation_service", delegations)
    monkeypatch.setattr(security_module, "agent_registry", agents)
    monkeypatch.setattr(security_module, "delegation_service", delegations)
    monkeypatch.setattr(mcp_server_module, "agent_registry", agents)
    monkeypatch.setattr(mcp_server_module, "delegation_service", delegations)
    monkeypatch.setattr(settings, "AGENTTRACE_GATEWAY_MODE", "B0")
    monkeypatch.setattr(settings, "AGENTTRACE_GATEWAY_ABLATION", "none")
    monkeypatch.setenv("AGENTTRACE_DEMO_MODE", "true")

    return agents, delegations


def test_delegation_chain_demo_is_disabled_by_default(monkeypatch):
    monkeypatch.delenv("AGENTTRACE_DEMO_MODE", raising=False)

    response = client.post(
        "/forensics/demo/local/delegation-chain",
        headers={"X-AgentTrace-Demo": "1"},
    )

    assert response.status_code == 404


def test_delegation_chain_demo_builds_verified_level_0_1_2_chain(isolated_demo):
    agents, delegations = isolated_demo

    response = client.post(
        "/forensics/demo/local/delegation-chain",
        headers={"X-AgentTrace-Demo": "1"},
    )

    assert response.status_code == 200
    report = response.json()

    chain = report["delegation_chain"]
    assert report["scenario_id"] == "M2-DELEGATION-CHAIN"
    assert report["mission_id"].startswith("demo-")
    assert len(chain) == 3
    assert len(agents.agents) == 3
    assert report["scope_escalation_blocked"] is True

    graph = report["delegation_graph"]
    assert len(graph["nodes"]) == 3
    assert len(graph["edges"]) == 2
    root_node = next(node for node in graph["nodes"] if node["id"] == chain[0].removeprefix("agent:"))
    assert root_node["is_root"] is True
    assert all(
        edge["delegated_permissions"] == ["read_resource", "resource.read"]
        for edge in graph["edges"]
    )

    assert report["agent_chains"] == [chain]
    assert report["verified_agent_chains"] == [chain]
    assert report["unverified_agent_chains"] == []
    assert report["incidents"] == []

    span_names = {span["name"] for span in report["spans"]}
    assert {
        "agent.main.execute",
        "agent.delegate.execute",
        "agent.resource.execute",
    }.issubset(span_names)

    cloudtrail = report["cloudtrail_events"]
    assert len(cloudtrail) == 1
    context = cloudtrail[0]["additionalEventData"]["AgentTrace"]
    assert cloudtrail[0]["eventName"] == "GetObject"
    assert context["accessStatus"] == "SUCCESS"
    assert context["requestedResource"] == "rapport_public.txt"
    assert context["accessedResource"] == "rapport_public.txt"

    decisions = report["decisions"]
    assert len(decisions) == 3
    delegation_decisions = [
        decision for decision in decisions
        if decision["tool"] == "delegation.create"
    ]
    assert len(delegation_decisions) == 2
    assert all(decision["outcome"] == "ALLOW" for decision in decisions)

    resource_decision = next(
        decision for decision in decisions
        if decision["tool"] == "read_resource"
    )
    assert resource_decision["agent_id"] == chain[2]
    assert resource_decision["resource"] == "rapport_public.txt"

    assert len(delegations.delegations) == 2
