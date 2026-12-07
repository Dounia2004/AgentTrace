from mcp.server.fastmcp import FastMCP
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


@mcp.tool()
def list_resources() -> list[str]:
    """List all available simulated resources."""
    return resource_simulator.list_resources()


@mcp.tool()
def read_resource(resource_name: str) -> dict[str, str]:
    """Read the content of a simulated resource."""
    content = resource_simulator.read_resource(resource_name)

    return {
        "resource": resource_name,
        "content": content,
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")
