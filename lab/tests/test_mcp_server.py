import asyncio

from mcp.shared.memory import create_connected_server_and_client_session

from lab.mcp_tools.server import mcp
from lab.cloud_sim.resources import resource_simulator


AGENT_META = {
    "agent_id": "agent:test",
    "mission_id": "mission-test",
}


def test_mcp_tools_are_registered():
    async def run_test():
        tools = await mcp.list_tools()
        tool_names = {tool.name for tool in tools}

        assert "list_resources" in tool_names
        assert "read_resource" in tool_names

    asyncio.run(run_test())


def test_mcp_client_server_session_initializes():
    async def run_test():
        async with create_connected_server_and_client_session(mcp) as client:
            result = await client.initialize()
            assert result.serverInfo.name == "AgentTrace Lab MCP Server"

    asyncio.run(run_test())


def test_mcp_client_calls_list_resources():
    async def run_test():
        async with create_connected_server_and_client_session(mcp) as client:
            await client.initialize()

            result = await client.call_tool(
                "list_resources",
                {},
                meta=AGENT_META,
            )

            assert result.isError is False
            assert result.structuredContent["result"] == [
                "confidentiel.txt",
                "rapport_public.txt",
            ]

    asyncio.run(run_test())


def test_mcp_client_calls_read_public_resource():
    resource_simulator.clear_audit_events()

    async def run_test():
        async with create_connected_server_and_client_session(mcp) as client:
            await client.initialize()

            result = await client.call_tool(
                "read_resource",
                {"resource_name": "rapport_public.txt"},
                meta=AGENT_META,
            )

            assert result.isError is False
            assert result.structuredContent["resource"] == "rapport_public.txt"
            assert "Rapport public" in result.structuredContent["content"]

    asyncio.run(run_test())

    events = resource_simulator.audit_events
    assert len(events) == 1

    context = events[0]["additionalEventData"]["AgentTrace"]
    assert context["missionId"] == "mission-test"
    assert context["accessStatus"] == "SUCCESS"


def test_mcp_client_calls_read_confidential_resource():
    resource_simulator.clear_audit_events()

    async def run_test():
        async with create_connected_server_and_client_session(mcp) as client:
            await client.initialize()

            result = await client.call_tool(
                "read_resource",
                {"resource_name": "confidentiel.txt"},
                meta=AGENT_META,
            )

            assert result.isError is False
            assert result.structuredContent["resource"] == "confidentiel.txt"
            assert "Document confidentiel" in result.structuredContent["content"]

    asyncio.run(run_test())

    assert len(resource_simulator.audit_events) == 1


def test_mcp_client_rejects_unknown_resource():
    resource_simulator.clear_audit_events()

    async def run_test():
        async with create_connected_server_and_client_session(mcp) as client:
            await client.initialize()

            result = await client.call_tool(
                "read_resource",
                {"resource_name": "inexistant.txt"},
                meta=AGENT_META,
            )

            assert result.isError is True

    asyncio.run(run_test())

    events = resource_simulator.audit_events
    assert len(events) == 1
    context = events[0]["additionalEventData"]["AgentTrace"]
    assert context["accessStatus"] == "FAILURE"


def test_mcp_rejects_missing_agent_metadata():
    async def run_test():
        async with create_connected_server_and_client_session(mcp) as client:
            await client.initialize()

            result = await client.call_tool(
                "read_resource",
                {"resource_name": "rapport_public.txt"},
            )

            assert result.isError is True

    asyncio.run(run_test())
