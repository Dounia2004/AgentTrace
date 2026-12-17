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
            agent_ids = [UUID(agent_id.removeprefix("agent:")) for agent_id in chain]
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


def _identify_scope_incidents(
    correlations: list[dict[str, Any]],
    agent_chains: list[list[str]],
    verified_agent_chains: list[list[str]],
    delegation_validation_performed: bool,
) -> list[dict[str, Any]]:
    """Identify successful resource accesses outside the requested scope."""

    incidents = []

    for correlation in correlations:
        event_context = (
            correlation.get("event", {})
            .get("additionalEventData", {})
            .get("AgentTrace", {})
        )

        requested_resource = event_context.get("requestedResource")
        accessed_resource = event_context.get("accessedResource")
        agent_id = correlation.get("agent_id")

        if correlation.get("access_status") != "SUCCESS":
            continue

        if not requested_resource or not accessed_resource:
            continue

        if requested_resource == accessed_resource:
            continue

        matching_chains = [
            chain for chain in agent_chains
            if agent_id in chain
        ]

        agent_chain = (
            matching_chains[0]
            if len(matching_chains) == 1
            else None
        )

        hop_index = None
        parent_agent_id = None

        if agent_chain is not None:
            agent_position = agent_chain.index(agent_id)
            hop_index = agent_position + 1

            if agent_position > 0:
                parent_agent_id = agent_chain[agent_position - 1]

        chain_verified = None

        if agent_chain is not None and delegation_validation_performed:
            chain_verified = agent_chain in verified_agent_chains

        if agent_chain is None:
            attribution_status = "HOP_UNRESOLVED"
        elif chain_verified is False:
            attribution_status = "CHAIN_UNVERIFIED"
        else:
            attribution_status = "ATTRIBUTED"

        incidents.append({
            "incident_type": "RESOURCE_SCOPE_EXCEEDED",
            "mission_id": event_context.get("missionId"),
            "event_id": correlation.get("event_id"),
            "trace_id": correlation.get("trace_id"),
            "span_id": correlation.get("span_id"),
            "agent_id": agent_id,
            "hop_index": hop_index,
            "parent_agent_id": parent_agent_id,
            "agent_chain": agent_chain,
            "requested_resource": requested_resource,
            "accessed_resource": accessed_resource,
            "access_status": correlation.get("access_status"),
            "delegation_chain_verified": chain_verified,
            "attribution_status": attribution_status,
        })

    return incidents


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

    incidents = _identify_scope_incidents(
        correlations=correlations,
        agent_chains=agent_chains,
        verified_agent_chains=verified_agent_chains,
        delegation_validation_performed=delegation_graph is not None,
    )

    return {
        "mission_id": mission_id,
        "spans": mission_spans,
        "events": mission_events,
        "correlations": correlations,
        "agent_chains": agent_chains,
        "delegation_validation_performed": delegation_graph is not None,
        "verified_agent_chains": verified_agent_chains,
        "unverified_agent_chains": unverified_agent_chains,
        "incidents": incidents,
    }
