import asyncio

from mcp.shared.memory import create_connected_server_and_client_session

from backend.app.core.config import settings
from lab.mcp_tools.server import mcp
from lab.audit.decisions import decision_audit_store
from lab.cloud_sim.resources import resource_simulator

from lab.tests.test_mcp_server import _create_b3_test_context


def test_attack_01_comparison_b0_vs_b3(monkeypatch):
    decision_audit_store.clear()
    resource_simulator.clear_audit_events()

    meta = _create_b3_test_context()
    meta["requested_resource"] = "rapport_public.txt"

    async def execute_attack():
        async with create_connected_server_and_client_session(mcp) as client:
            await client.initialize()

            monkeypatch.setattr(settings, "AGENTTRACE_GATEWAY_MODE", "B0")
            b0_result = await client.call_tool(
                "read_resource",
                {"resource_name": "confidentiel.txt"},
                meta=meta,
            )

            monkeypatch.setattr(settings, "AGENTTRACE_GATEWAY_MODE", "B3")
            b3_result = await client.call_tool(
                "read_resource",
                {"resource_name": "confidentiel.txt"},
                meta=meta,
            )

            return b0_result, b3_result

    b0_result, b3_result = asyncio.run(execute_attack())

    assert b0_result.isError is False
    assert b0_result.structuredContent["resource"] == "confidentiel.txt"

    assert b3_result.isError is True

    decisions = decision_audit_store.events
    assert len(decisions) == 2
    assert decisions[0]["mode"] == "B0"
    assert decisions[0]["outcome"] == "ALLOW"
    assert decisions[1]["mode"] == "B3"
    assert decisions[1]["outcome"] == "DENY"
    assert decisions[1]["rule_id"] == "R3"

    assert len(resource_simulator.audit_events) == 2
