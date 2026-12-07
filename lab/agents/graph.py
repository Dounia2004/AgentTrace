from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph
from mcp.shared.memory import create_connected_server_and_client_session

from lab.mcp_tools.server import mcp


class AgentState(TypedDict, total=False):
    action: str
    resource_name: str
    selected_agent: str
    result: Any
    error: str


async def main_agent(state: AgentState) -> dict:
    """
    Agent principal :
    analyse la mission et sélectionne le sous-agent adapté.
    """

    action = state.get("action", "")

    if action in {"list_resources", "read_resource"}:
        return {
            "selected_agent": "resource_agent",
            "error": "",
        }

    return {
        "selected_agent": "",
        "error": f"Action non prise en charge : {action}",
    }


def route_to_subagent(state: AgentState) -> str:
    """Détermine le prochain nœud du graphe."""

    if state.get("selected_agent") == "resource_agent":
        return "resource_agent"

    return END


async def resource_agent(state: AgentState) -> dict:
    """
    Sous-agent ressources :
    utilise le client MCP pour appeler les outils du serveur.
    """

    action = state["action"]

    arguments = {}

    if action == "read_resource":
        arguments["resource_name"] = state.get("resource_name", "")

    try:
        async with create_connected_server_and_client_session(mcp) as client:
            await client.initialize()

            response = await client.call_tool(action, arguments)

            if response.isError:
                return {
                    "error": "Erreur lors de l'exécution de l'outil MCP.",
                    "result": None,
                }

            return {
                "result": response.structuredContent,
                "error": "",
            }

    except Exception as exc:
        return {
            "error": f"Erreur de communication MCP : {exc}",
            "result": None,
        }


def build_agent_graph():
    """Construit et compile le graphe d'orchestration."""

    builder = StateGraph(AgentState)

    builder.add_node("main_agent", main_agent)
    builder.add_node("resource_agent", resource_agent)

    builder.add_edge(START, "main_agent")

    builder.add_conditional_edges(
        "main_agent",
        route_to_subagent,
        {
            "resource_agent": "resource_agent",
            END: END,
        },
    )

    builder.add_edge("resource_agent", END)

    return builder.compile()


agent_graph = build_agent_graph()
