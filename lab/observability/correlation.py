from typing import Any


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
    }
