from typing import Any
from uuid import UUID


def _reconstruct_agent_chains(spans: list[Any]) -> list[list[str]]:
    """Reconstruct agent hierarchies from OpenTelemetry parent contexts."""

    spans_by_context = {}

    for span in spans:
        context = span.get_span_context()
        key = (context.trace_id, context.span_id)
        spans_by_context[key] = span

    children = {key: [] for key in spans_by_context}

    for key, span in spans_by_context.items():
        parent = span.parent

        if parent is None:
            continue

        parent_key = (parent.trace_id, parent.span_id)

        if parent_key in spans_by_context:
            children[parent_key].append(key)

    chains = []

    for key, span in spans_by_context.items():
        if children[key]:
            continue

        chain = []
        current_key = key
        visited = set()

        while current_key in spans_by_context:
            if current_key in visited:
                break

            visited.add(current_key)
            current_span = spans_by_context[current_key]
            agent_id = current_span.attributes.get("agent.id")

            if agent_id:
                chain.append(agent_id)

            parent = current_span.parent

            if parent is None:
                break

            current_key = (parent.trace_id, parent.span_id)

        chain.reverse()

        if len(chain) >= 2 and chain not in chains:
            chains.append(chain)

    return chains


def _verify_agent_chains(
    chains: list[list[str]],
    delegation_graph: Any,
) -> tuple[list[list[str]], list[list[str]]]:
    """Verify observed agent chains against a mission delegation graph."""

    verified = []
    unverified = []

    for chain in chains:
        try:
            agent_ids = [UUID(agent_id) for agent_id in chain]
        except (ValueError, TypeError, AttributeError):
            unverified.append(chain)
            continue

        nodes_exist = all(
            delegation_graph.has_node(agent_id)
            for agent_id in agent_ids
        )

        edges_exist = all(
            delegation_graph.has_edge(parent_id, child_id)
            for parent_id, child_id in zip(agent_ids, agent_ids[1:])
        )

        if nodes_exist and edges_exist:
            verified.append(chain)
        else:
            unverified.append(chain)

    return verified, unverified


def correlate_mission_evidence(
    spans: list[Any],
    events: list[dict[str, Any]],
    mission_id: str,
    delegation_graph: Any | None = None,
) -> dict[str, Any]:
    """Correlate mission traces, CloudTrail events and delegation evidence."""

    if not isinstance(mission_id, str) or not mission_id.strip():
        raise ValueError("mission_id must not be empty.")

    mission_spans = [
        span
        for span in spans
        if span.attributes.get("mission.id") == mission_id
    ]

    mission_events = [
        event
        for event in events
        if event.get("additionalEventData", {})
        .get("AgentTrace", {})
        .get("missionId") == mission_id
    ]

    spans_by_context = {}

    for span in mission_spans:
        context = span.get_span_context()
        key = (
            format(context.trace_id, "032x"),
            format(context.span_id, "016x"),
        )
        spans_by_context[key] = span

    correlations = []

    for event in mission_events:
        context = (
            event.get("additionalEventData", {})
            .get("AgentTrace", {})
        )

        trace_id = context.get("traceId")
        span_id = context.get("spanId")

        if not trace_id or not span_id:
            continue

        span = spans_by_context.get((trace_id, span_id))

        if span is None:
            continue

        correlations.append({
            "trace_id": trace_id,
            "span_id": span_id,
            "agent_id": span.attributes.get("agent.id"),
            "event_id": event.get("eventID"),
            "access_status": context.get("accessStatus"),
            "event": event,
        })

    agent_chains = _reconstruct_agent_chains(mission_spans)

    verified_agent_chains = []
    unverified_agent_chains = []

    if delegation_graph is not None:
        (
            verified_agent_chains,
            unverified_agent_chains,
        ) = _verify_agent_chains(agent_chains, delegation_graph)

    return {
        "mission_id": mission_id,
        "spans": mission_spans,
        "events": mission_events,
        "correlations": correlations,
        "agent_chains": agent_chains,
        "delegation_validation_performed": delegation_graph is not None,
        "verified_agent_chains": verified_agent_chains,
        "unverified_agent_chains": unverified_agent_chains,
    }
