from typing import Any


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


def correlate_mission_evidence(
    spans: list[Any],
    events: list[dict[str, Any]],
    mission_id: str,
) -> dict[str, Any]:
    """Correlate OpenTelemetry spans and CloudTrail events for one mission."""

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

    return {
        "mission_id": mission_id,
        "spans": mission_spans,
        "events": mission_events,
        "correlations": correlations,
        "agent_chains": _reconstruct_agent_chains(mission_spans),
    }
