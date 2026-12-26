from typing import Any
from uuid import UUID


def _span_attributes(span: Any) -> dict:
    """Return attributes from an OpenTelemetry span or persisted span."""
    if isinstance(span, dict):
        return span.get("attributes", {})
    return span.attributes


def _span_context_ids(span: Any) -> tuple[str, str]:
    """Return normalized trace and span identifiers."""
    if isinstance(span, dict):
        return (
            str(span.get("trace_id", "")).lower().zfill(32),
            str(span.get("span_id", "")).lower().zfill(16),
        )

    context = span.get_span_context()
    return (
        format(context.trace_id, "032x"),
        format(context.span_id, "016x"),
    )


def _span_parent_ids(span: Any) -> tuple[str, str] | None:
    """Return the parent context identifiers when available."""
    if isinstance(span, dict):
        parent_span_id = span.get("parent_span_id")
        trace_id = span.get("trace_id")

        if not parent_span_id or not trace_id:
            return None

        return (
            str(trace_id).lower().zfill(32),
            str(parent_span_id).lower().zfill(16),
        )

    parent = span.parent

    if parent is None:
        return None

    return (
        format(parent.trace_id, "032x"),
        format(parent.span_id, "016x"),
    )


def _span_mission_id(span: Any) -> str | None:
    """Read the mission identifier from either span representation."""
    if isinstance(span, dict):
        return span.get("mission_id") or _span_attributes(span).get("mission.id")

    return span.attributes.get("mission.id")


def _span_agent_id(span: Any) -> str | None:
    """Read the agent identifier from either span representation."""
    if isinstance(span, dict):
        return span.get("agent_id") or _span_attributes(span).get("agent.id")

    return span.attributes.get("agent.id")


def _reconstruct_agent_chains(spans: list[Any]) -> list[list[str]]:
    """Reconstruct agent hierarchies from persisted or live spans."""
    spans_by_context = {}

    for span in spans:
        key = _span_context_ids(span)
        spans_by_context[key] = span

    children = {key: [] for key in spans_by_context}

    for key, span in spans_by_context.items():
        parent_key = _span_parent_ids(span)

        if parent_key in spans_by_context:
            children[parent_key].append(key)

    chains = []

    for key in spans_by_context:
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
            agent_id = _span_agent_id(current_span)

            if agent_id:
                chain.append(agent_id)

            parent_key = _span_parent_ids(current_span)

            if parent_key is None:
                break

            current_key = parent_key

        chain.reverse()

        # Nested spans executed by the same agent are one hop, not a
        # parent/child delegation, so consecutive duplicates are collapsed.
        collapsed_chain = []

        for agent_id in chain:
            if not collapsed_chain or collapsed_chain[-1] != agent_id:
                collapsed_chain.append(agent_id)

        chain = collapsed_chain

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
            agent_ids = [
                UUID(agent_id.removeprefix("agent:"))
                for agent_id in chain
            ]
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
    """Correlate live or persisted traces with CloudTrail evidence."""
    if not isinstance(mission_id, str) or not mission_id.strip():
        raise ValueError("mission_id must not be empty.")

    mission_id = mission_id.strip()

    mission_spans = [
        span for span in spans
        if _span_mission_id(span) == mission_id
    ]

    mission_events = [
        event for event in events
        if (
            event.get("additionalEventData", {})
            .get("AgentTrace", {})
            .get("missionId") == mission_id
        )
    ]

    spans_by_context = {
        _span_context_ids(span): span
        for span in mission_spans
    }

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

        key = (
            str(trace_id).lower().zfill(32),
            str(span_id).lower().zfill(16),
        )
        span = spans_by_context.get(key)

        if span is None:
            continue

        correlations.append({
            "trace_id": key[0],
            "span_id": key[1],
            "agent_id": _span_agent_id(span),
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
