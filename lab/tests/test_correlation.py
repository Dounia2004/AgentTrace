import pytest

from lab.observability.correlation import correlate_mission_evidence
from lab.observability.tracing import trace_recorder


def test_correlate_mission_evidence_matches_trace_and_event():
    trace_recorder.clear()

    mission_id = "mission-correlation-unit"

    with trace_recorder.start_span(
        "agent.resource.execute",
        mission_id=mission_id,
        agent_id="agent:test",
    ):
        pass

    spans = trace_recorder.get_finished_spans()
    context = spans[0].get_span_context()

    trace_id = format(context.trace_id, "032x")
    span_id = format(context.span_id, "016x")

    event = {
        "eventID": "event-test-001",
        "additionalEventData": {
            "AgentTrace": {
                "missionId": mission_id,
                "traceId": trace_id,
                "spanId": span_id,
                "accessStatus": "SUCCESS",
            }
        },
    }

    result = correlate_mission_evidence(
        spans,
        [event],
        mission_id,
    )

    assert len(result["spans"]) == 1
    assert len(result["events"]) == 1
    assert len(result["correlations"]) == 1
    assert result["correlations"][0]["agent_id"] == "agent:test"
    assert result["correlations"][0]["event_id"] == "event-test-001"


def test_correlate_mission_evidence_excludes_other_missions():
    trace_recorder.clear()

    with trace_recorder.start_span(
        "agent.resource.execute",
        mission_id="mission-A",
        agent_id="agent:A",
    ):
        pass

    spans = trace_recorder.get_finished_spans()

    event = {
        "additionalEventData": {
            "AgentTrace": {
                "missionId": "mission-B",
                "traceId": "trace-other",
                "spanId": "span-other",
            }
        }
    }

    result = correlate_mission_evidence(
        spans,
        [event],
        "mission-A",
    )

    assert len(result["spans"]) == 1
    assert result["events"] == []
    assert result["correlations"] == []


def test_correlate_mission_evidence_rejects_empty_mission_id():
    with pytest.raises(ValueError, match="mission_id must not be empty"):
        correlate_mission_evidence([], [], "")


def test_unmatched_cloudtrail_event_is_not_attributed_to_an_agent():
    trace_recorder.clear()

    mission_id = "mission-unmatched-event"

    with trace_recorder.start_span(
        "agent.resource.execute",
        mission_id=mission_id,
        agent_id="agent:known",
    ):
        pass

    spans = trace_recorder.get_finished_spans()

    event = {
        "eventID": "event-unmatched",
        "userIdentity": {
            "principalId": "agent:unknown",
        },
        "additionalEventData": {
            "AgentTrace": {
                "missionId": mission_id,
                "traceId": "00000000000000000000000000000001",
                "spanId": "0000000000000001",
                "accessStatus": "SUCCESS",
            }
        },
    }

    result = correlate_mission_evidence(
        spans,
        [event],
        mission_id,
    )

    assert len(result["spans"]) == 1
    assert len(result["events"]) == 1
    assert result["correlations"] == []
