import asyncio

import pytest
from mcp.shared.memory import create_connected_server_and_client_session

from lab.mcp_tools.server import (
    list_resources,
    read_resource,
    mcp,
)
from lab.cloud_sim.resources import ResourceNotFoundError


def test_mcp_list_resources():
    resources = list_resources()

    assert resources == [
        "confidentiel.txt",
        "rapport_public.txt",
    ]


def test_mcp_read_public_resource():
    result = read_resource("rapport_public.txt")

    assert result["resource"] == "rapport_public.txt"
    assert "Rapport public" in result["content"]


def test_mcp_read_confidential_resource():
    result = read_resource("confidentiel.txt")

    assert result["resource"] == "confidentiel.txt"
    assert "Document confidentiel" in result["content"]


def test_mcp_read_unknown_resource():
    with pytest.raises(ResourceNotFoundError):
        read_resource("inexistant.txt")


def test_mcp_tools_are_registered():
    async def get_tools():
        return await mcp.list_tools()

    tools = asyncio.run(get_tools())

    tool_names = {tool.name for tool in tools}

    assert "list_resources" in tool_names
    assert "read_resource" in tool_names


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

            result = await client.call_tool("list_resources", {})

            assert result.isError is False
            assert result.structuredContent["result"] == [
                "confidentiel.txt",
                "rapport_public.txt",
            ]

    asyncio.run(run_test())


def test_mcp_client_calls_read_resource():
    async def run_test():
        async with create_connected_server_and_client_session(mcp) as client:
            await client.initialize()

            result = await client.call_tool(
                "read_resource",
                {"resource_name": "rapport_public.txt"},
            )

            assert result.isError is False
            assert result.structuredContent["resource"] == "rapport_public.txt"
            assert "Rapport public" in result.structuredContent["content"]

    asyncio.run(run_test())
