import pytest

from lab.observability.tracing import TraceRecorder


def test_trace_records_mission_and_agent():
    recorder = TraceRecorder()

    with recorder.start_span(
        "resource.read",
        mission_id="mission-test",
        agent_id="agent:resource_agent",
    ):
        pass

    spans = recorder.get_finished_spans()

    assert len(spans) == 1
    assert spans[0].name == "resource.read"
    assert spans[0].attributes["mission.id"] == "mission-test"
    assert spans[0].attributes["agent.id"] == "agent:resource_agent"

    recorder.shutdown()


def test_trace_records_scenario_id():
    recorder = TraceRecorder()

    with recorder.start_span(
        "resource.read",
        mission_id="mission-test",
        agent_id="agent:resource_agent",
        scenario_id="ATTACK-01",
    ):
        pass

    spans = recorder.get_finished_spans()

    assert len(spans) == 1
    assert spans[0].attributes["scenario.id"] == "ATTACK-01"

    recorder.shutdown()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("mission_id", ""),
        ("agent_id", ""),
    ],
)
def test_trace_rejects_empty_context(field, value):
    recorder = TraceRecorder()

    context = {
        "mission_id": "mission-test",
        "agent_id": "agent:resource_agent",
    }
    context[field] = value

    with pytest.raises(ValueError):
        with recorder.start_span("resource.read", **context):
            pass

    recorder.shutdown()


def test_trace_rejects_empty_scenario_id():
    recorder = TraceRecorder()

    with pytest.raises(ValueError):
        with recorder.start_span(
            "resource.read",
            mission_id="mission-test",
            agent_id="agent:resource_agent",
            scenario_id="",
        ):
            pass

    recorder.shutdown()

def test_persisted_span_contains_operation_name(monkeypatch):
    import lab.observability.tracing as tracing

    persisted = []
    monkeypatch.setattr(
        tracing,
        "persist_span",
        lambda payload: persisted.append(payload),
    )

    recorder = TraceRecorder()

    with recorder.start_span(
        "agent.main.execute",
        mission_id="mission-name-test",
        agent_id="agent-main",
    ):
        pass

    assert len(persisted) == 1
    assert persisted[0]["name"] == "agent.main.execute"

    recorder.shutdown()
