from mcp.server.fastmcp import Context, FastMCP
from mcp.server.fastmcp.server import Settings

from lab.cloud_sim.resources import resource_simulator


# Resolve the FastMCP Settings forward references.
Settings.model_rebuild()


mcp = FastMCP(
    name="AgentTrace Lab MCP Server",
    instructions=(
        "Expose simulated local resources to AgentTrace agents. "
        "Access-control policies will be enforced by the gateway."
    ),
)


def get_agent_context(ctx: Context) -> tuple[str, str]:
    """Extract the synthetic agent and mission context from MCP metadata."""
    meta = ctx.request_context.meta

    if meta is None:
        raise ValueError("Agent and mission metadata are required.")

    agent_id = getattr(meta, "agent_id", None)
    mission_id = getattr(meta, "mission_id", None)

    if (
        not isinstance(agent_id, str)
        or not agent_id.strip()
        or not isinstance(mission_id, str)
        or not mission_id.strip()
    ):
        raise ValueError("Valid agent_id and mission_id metadata are required.")

    return agent_id, mission_id


@mcp.tool()
def list_resources(ctx: Context) -> list[str]:
    """List all available simulated resources."""
    get_agent_context(ctx)
    return resource_simulator.list_resources()


@mcp.tool()
def read_resource(resource_name: str, ctx: Context) -> dict[str, str]:
    """Read a resource and generate its audit event."""
    agent_id, mission_id = get_agent_context(ctx)
    meta = ctx.request_context.meta

    requested_resource = getattr(meta, "requested_resource", resource_name)
    scenario_id = getattr(meta, "scenario_id", None)

    content = resource_simulator.read_resource(
        resource_name,
        agent_id=agent_id,
        mission_id=mission_id,
        requested_resource=requested_resource,
        scenario_id=scenario_id,
        trace_id=getattr(meta, "trace_id", None),
        span_id=getattr(meta, "span_id", None),
    )

    return {
        "resource": resource_name,
        "content": content,
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")
