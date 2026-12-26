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


def _create_scope_test_evidence(mission_id, access_status="SUCCESS",
                                requested="rapport_public.txt",
                                accessed="confidentiel.txt"):
    trace_recorder.clear()

    with trace_recorder.start_span(
        "agent.main.execute",
        mission_id=mission_id,
        agent_id="agent:main",
    ):
        with trace_recorder.start_span(
            "agent.resource.execute",
            mission_id=mission_id,
            agent_id="agent:resource",
        ):
            pass

    spans = trace_recorder.get_finished_spans()

    resource_span = next(
        span for span in spans
        if span.attributes.get("agent.id") == "agent:resource"
    )

    context = resource_span.get_span_context()

    event = {
        "eventID": "event-scope-test",
        "additionalEventData": {
            "AgentTrace": {
                "missionId": mission_id,
                "traceId": format(context.trace_id, "032x"),
                "spanId": format(context.span_id, "016x"),
                "requestedResource": requested,
                "accessedResource": accessed,
                "accessStatus": access_status,
            }
        },
    }

    return spans, event


def test_ef12_identifies_agent_and_hop_for_scope_violation():
    mission_id = "mission-ef12-violation"
    spans, event = _create_scope_test_evidence(mission_id)

    result = correlate_mission_evidence(spans, [event], mission_id)

    assert len(result["incidents"]) == 1

    incident = result["incidents"][0]

    assert incident["incident_type"] == "RESOURCE_SCOPE_EXCEEDED"
    assert incident["mission_id"] == mission_id
    assert incident["agent_id"] == "agent:resource"
    assert incident["parent_agent_id"] == "agent:main"
    assert incident["hop_index"] == 2
    assert incident["agent_chain"] == [
        "agent:main",
        "agent:resource",
    ]
    assert incident["requested_resource"] == "rapport_public.txt"
    assert incident["accessed_resource"] == "confidentiel.txt"
    assert incident["attribution_status"] == "ATTRIBUTED"


def test_ef12_does_not_report_matching_resource_as_incident():
    mission_id = "mission-ef12-matching"
    spans, event = _create_scope_test_evidence(
        mission_id,
        requested="rapport_public.txt",
        accessed="rapport_public.txt",
    )

    result = correlate_mission_evidence(spans, [event], mission_id)

    assert result["incidents"] == []


def test_ef12_does_not_report_failed_access_as_scope_violation():
    mission_id = "mission-ef12-failure"
    spans, event = _create_scope_test_evidence(
        mission_id,
        access_status="FAILURE",
        requested="rapport_public.txt",
        accessed="inexistant.txt",
    )

    result = correlate_mission_evidence(spans, [event], mission_id)

    assert len(result["correlations"]) == 1
    assert result["incidents"] == []


def test_ef12_does_not_attribute_unmatched_event():
    mission_id = "mission-ef12-unmatched"
    spans, event = _create_scope_test_evidence(mission_id)

    event["additionalEventData"]["AgentTrace"]["spanId"] = (
        "0000000000000001"
    )

    result = correlate_mission_evidence(spans, [event], mission_id)

    assert result["correlations"] == []
    assert result["incidents"] == []


def test_chain_verification_accepts_agent_prefix():
    import networkx as nx
    from uuid import uuid4

    from lab.observability.correlation import _verify_agent_chains

    parent, child = uuid4(), uuid4()
    graph = nx.DiGraph([(parent, child)])
    chain = [f"agent:{parent}", f"agent:{child}"]

    assert _verify_agent_chains([chain], graph) == ([chain], [])


def test_nested_spans_from_same_agent_do_not_form_a_delegation_chain():
    trace_recorder.clear()

    mission_id = "mission-single-agent-nested"

    with trace_recorder.start_span(
        "agent.main.execute",
        mission_id=mission_id,
        agent_id="agent:solo",
    ):
        with trace_recorder.start_span(
            "agent.resource.execute",
            mission_id=mission_id,
            agent_id="agent:solo",
        ):
            pass

    result = correlate_mission_evidence(
        trace_recorder.get_finished_spans(),
        [],
        mission_id,
    )

    assert result["agent_chains"] == []
    assert result["verified_agent_chains"] == []
    assert result["unverified_agent_chains"] == []
