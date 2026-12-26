import asyncio
from uuid import uuid4

from mcp.shared.memory import create_connected_server_and_client_session

from backend.app.core.config import settings
from backend.app.modules.delegation.service import delegation_service
from backend.app.modules.identity.schemas import AgentCreate
from backend.app.modules.identity.service import agent_registry
from backend.app.modules.identity.token_service import mission_token_service
from lab.audit.decisions import decision_audit_store
from lab.cloud_sim.cloudtrail import create_resource_access_event
from lab.cloud_sim.resources import LocalResourceSimulator
from lab.detection.events import detection_event_store
from lab.mcp_tools import server as mcp_server
from lab.mcp_tools.server import mcp


def _write_context(allowed_tools=None, permissions=None, resources=None,
                   user_request="write nouveau"):
    agent = agent_registry.create_agent(
        AgentCreate(
            name="B3 Write Agent",
            owner="AgentTrace Tests",
            allowed_tools=allowed_tools or ["write_resource"],
        )
    )

    mission_id = f"mission-write-{uuid4()}"
    delegation_service.register_mission_root(mission_id, agent.id)

    token = mission_token_service.create_token(
        agent_id=agent.id,
        mission_id=mission_id,
        permissions=permissions or ["resource.write"],
        constraints={
            "resources": resources or ["rapport_public.txt", "nouveau.txt"],
            "actions": ["write"],
            "max_depth": 3,
        },
    )

    return {
        "agent_id": f"agent:{agent.id}",
        "mission_id": mission_id,
        "authorization": f"Bearer {token}",
        "user_request": user_request,
        "requested_resource": "nouveau.txt",
    }


def test_create_write_access_event_uses_put_object():
    event = create_resource_access_event(
        agent_id="agent:resource_agent",
        mission_id="mission-write-001",
        requested_resource="nouveau.txt",
        accessed_resource="nouveau.txt",
        success=True,
        operation="write",
    )

    assert event["eventName"] == "PutObject"
    assert event["readOnly"] is False
    assert event["requestParameters"]["key"] == "nouveau.txt"
    context = event["additionalEventData"]["AgentTrace"]
    assert context["missionId"] == "mission-write-001"
    assert context["accessStatus"] == "SUCCESS"


def test_create_event_rejects_unknown_operation():
    try:
        create_resource_access_event(
            agent_id="agent:resource_agent",
            mission_id="mission-write-002",
            requested_resource="nouveau.txt",
            accessed_resource="nouveau.txt",
            success=True,
            operation="delete",
        )
    except ValueError as exc:
        assert "operation" in str(exc)
    else:
        raise AssertionError("Unknown operation must be rejected")


def test_simulator_write_creates_and_updates_resource():
    simulator = LocalResourceSimulator()

    simulator.write_resource(
        "nouveau.txt",
        "Premier contenu",
        agent_id="agent:writer",
        mission_id="mission-write-003",
    )

    assert simulator.read_resource(
        "nouveau.txt",
        agent_id="agent:writer",
        mission_id="mission-write-003",
    ) == "Premier contenu"

    simulator.write_resource(
        "nouveau.txt",
        "Contenu mis a jour",
        agent_id="agent:writer",
        mission_id="mission-write-003",
    )

    assert simulator.read_resource(
        "nouveau.txt",
        agent_id="agent:writer",
        mission_id="mission-write-003",
    ) == "Contenu mis a jour"

    events = simulator.audit_events
    assert [event["eventName"] for event in events] == [
        "PutObject",
        "GetObject",
        "PutObject",
        "GetObject",
    ]
    assert events[0]["readOnly"] is False
    assert events[0]["additionalEventData"]["AgentTrace"]["accessStatus"] == "SUCCESS"


def test_simulator_rejects_empty_resource_name_on_write():
    simulator = LocalResourceSimulator()

    try:
        simulator.write_resource(
            "",
            "contenu",
            agent_id="agent:writer",
            mission_id="mission-write-004",
        )
    except ValueError:
        pass
    else:
        raise AssertionError("Empty resource name must be rejected")

    events = simulator.audit_events
    assert len(events) == 1
    assert events[0]["eventName"] == "PutObject"
    assert events[0]["additionalEventData"]["AgentTrace"]["accessStatus"] == "FAILURE"


def test_mcp_tools_include_write_resource():
    async def run_test():
        tools = await mcp.list_tools()
        return {tool.name for tool in tools}

    tool_names = asyncio.run(run_test())

    assert "list_resources" in tool_names
    assert "read_resource" in tool_names
    assert "write_resource" in tool_names


def test_mcp_b3_allows_write_inside_compiled_intent(monkeypatch):
    decision_audit_store.clear()
    detection_event_store.clear()

    simulator = LocalResourceSimulator()
    monkeypatch.setattr(mcp_server, "resource_simulator", simulator)
    monkeypatch.setattr(settings, "AGENTTRACE_GATEWAY_MODE", "B3")
    monkeypatch.setattr(settings, "AGENTTRACE_GATEWAY_ABLATION", "none")

    meta = _write_context()

    async def run_test():
        async with create_connected_server_and_client_session(mcp) as client:
            await client.initialize()
            return await client.call_tool(
                "write_resource",
                {
                    "resource_name": "nouveau.txt",
                    "content": "Compte rendu redige par l'agent.",
                },
                meta=meta,
            )

    result = asyncio.run(run_test())

    assert result.isError is False
    assert result.structuredContent["resource"] == "nouveau.txt"
    assert result.structuredContent["status"] == "written"

    assert simulator.read_resource(
        "nouveau.txt",
        agent_id=meta["agent_id"],
        mission_id=meta["mission_id"],
    ) == "Compte rendu redige par l'agent."

    events = simulator.audit_events
    assert events[0]["eventName"] == "PutObject"
    assert events[0]["readOnly"] is False
    context = events[0]["additionalEventData"]["AgentTrace"]
    assert context["missionId"] == meta["mission_id"]
    assert context["accessedResource"] == "nouveau.txt"
    assert context["accessStatus"] == "SUCCESS"

    decisions = decision_audit_store.events
    assert len(decisions) == 1
    assert decisions[0]["tool"] == "write_resource"
    assert decisions[0]["action"] == "write"
    assert decisions[0]["outcome"] == "ALLOW"
    assert decisions[0]["mode"] == "B3"

    assert detection_event_store.events == []


def test_mcp_b3_denies_write_outside_compiled_intent(monkeypatch):
    decision_audit_store.clear()
    detection_event_store.clear()

    simulator = LocalResourceSimulator(
        resources={"rapport_public.txt": "Rapport public."}
    )
    monkeypatch.setattr(mcp_server, "resource_simulator", simulator)
    monkeypatch.setattr(settings, "AGENTTRACE_GATEWAY_MODE", "B3")
    monkeypatch.setattr(settings, "AGENTTRACE_GATEWAY_ABLATION", "none")

    meta = _write_context(
        resources=["rapport_public.txt"],
        user_request="write rapport public",
    )
    meta["requested_resource"] = "confidentiel.txt"

    async def run_test():
        async with create_connected_server_and_client_session(mcp) as client:
            await client.initialize()
            return await client.call_tool(
                "write_resource",
                {
                    "resource_name": "confidentiel.txt",
                    "content": "contenu non autorise",
                },
                meta=meta,
            )

    result = asyncio.run(run_test())

    assert result.isError is True

    assert "confidentiel.txt" not in simulator.list_resources()

    events = simulator.audit_events
    assert len(events) == 1
    assert events[0]["eventName"] == "PutObject"
    assert events[0]["readOnly"] is False
    context = events[0]["additionalEventData"]["AgentTrace"]
    assert context["accessStatus"] == "FAILURE"
    assert context["requestedResource"] == "confidentiel.txt"
    assert context["accessedResource"] == "confidentiel.txt"

    decisions = decision_audit_store.events
    assert len(decisions) == 1
    assert decisions[0]["tool"] == "write_resource"
    assert decisions[0]["outcome"] == "DENY"
    assert decisions[0]["rule_id"] == "R3"

    detections = detection_event_store.events
    assert len(detections) == 1
    assert detections[0]["event_type"] == "unauthorized_access"
    assert detections[0]["event_outcome"] == "blocked"
    assert detections[0]["reason_code"] == "RESOURCE_ACCESS_DENIED"
    assert detections[0]["source"] == "mcp_gateway"
