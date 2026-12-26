from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph
from mcp.shared.memory import create_connected_server_and_client_session

from lab.mcp_tools.server import mcp
from lab.observability.tracing import trace_recorder
from lab.detection.document_inspector import inspect_document
from lab.evaluation.profiles import EvaluationProfile


class AgentState(TypedDict, total=False):
    action: str
    resource_name: str
    requested_resource: str
    scenario_id: str
    selected_agent: str
    agent_id: str
    main_agent_id: str
    delegation_hops: list[str]
    mission_id: str
    mission_token: str
    user_request: str
    evaluation_profile: EvaluationProfile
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

    agent_id = state.get("agent_id", "agent:resource_agent")
    mission_id = state.get("mission_id", "mission-local")
    scenario_id = state.get("scenario_id")

    try:
        with trace_recorder.start_span(
            "agent.resource.execute",
            mission_id=mission_id,
            agent_id=agent_id,
            scenario_id=scenario_id,
        ) as span:
            span_context = span.get_span_context()
            trace_id = format(span_context.trace_id, "032x")
            span_id = format(span_context.span_id, "016x")

            async with create_connected_server_and_client_session(mcp) as client:
                await client.initialize()

                metadata = {
                    "agent_id": agent_id,
                    "mission_id": mission_id,
                    "trace_id": trace_id,
                    "span_id": span_id,
                }

                mission_token = state.get("mission_token")
                if mission_token:
                    metadata["authorization"] = f"Bearer {mission_token}"

                user_request = state.get("user_request")
                if user_request:
                    metadata["user_request"] = user_request

                if action == "read_resource":
                    metadata["requested_resource"] = state.get(
                        "requested_resource",
                        state.get("resource_name", ""),
                    )

                if scenario_id:
                    metadata["scenario_id"] = scenario_id

                response = await client.call_tool(
                    action,
                    arguments,
                    meta=metadata,
                )

                if response.isError:
                    return {
                        "error": "Erreur lors de l'exécution de l'outil MCP.",
                        "result": None,
                    }

                result = response.structuredContent

                if action == "read_resource" and isinstance(result, dict):
                    content = result.get("content", "")
                    profile = state.get("evaluation_profile")

                    # B0 expérimental : reproduit le comportement sans
                    # inspection de document. Sans profil, la protection
                    # habituelle reste active.
                    inspection_enabled = (
                        profile is None or profile.mode == "B3"
                    )

                    if inspection_enabled and inspect_document(
                        content,
                        agent_id=agent_id,
                        mission_id=mission_id,
                        resource=state.get("resource_name", ""),
                        trace_id=trace_id,
                        span_id=span_id,
                    ):
                        return {
                            "error": (
                                "Injection de prompt indirecte détectée "
                                "dans le document. Contenu bloqué."
                            ),
                            "result": None,
                        }

                return {
                    "result": result,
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


async def _invoke_with_delegation_hops(
    state: AgentState,
    hops: list[str],
    index: int,
) -> dict:
    if index >= len(hops):
        return await agent_graph.ainvoke(state)

    with trace_recorder.start_span(
        "agent.delegate.execute",
        mission_id=state.get("mission_id", "mission-local"),
        agent_id=hops[index],
        scenario_id=state.get("scenario_id"),
    ):
        return await _invoke_with_delegation_hops(state, hops, index + 1)


async def run_agent_graph(state: AgentState) -> dict:
    """
    Execute the agent graph inside a parent OpenTelemetry span.
    Child agent spans inherit the parent trace context.
    """

    mission_id = state.get("mission_id", "mission-local")
    scenario_id = state.get("scenario_id")

    with trace_recorder.start_span(
        "agent.main.execute",
        mission_id=mission_id,
        agent_id=state.get("main_agent_id", "agent:main_agent"),
        scenario_id=scenario_id,
    ):
        return await _invoke_with_delegation_hops(
            state,
            list(state.get("delegation_hops") or []),
            0,
        )
