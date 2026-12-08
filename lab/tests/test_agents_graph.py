import asyncio

from lab.agents.graph import agent_graph


def test_graph_reads_public_resource():
    async def run_test():
        result = await agent_graph.ainvoke({
            "action": "read_resource",
            "resource_name": "rapport_public.txt",
        })

        assert result["selected_agent"] == "resource_agent"
        assert result["error"] == ""
        assert result["result"]["resource"] == "rapport_public.txt"
        assert "Rapport public" in result["result"]["content"]

    asyncio.run(run_test())


def test_graph_lists_resources():
    async def run_test():
        result = await agent_graph.ainvoke({
            "action": "list_resources",
        })

        assert result["selected_agent"] == "resource_agent"
        assert result["error"] == ""
        assert result["result"]["result"] == [
            "confidentiel.txt",
            "rapport_public.txt",
        ]

    asyncio.run(run_test())


def test_graph_rejects_unknown_action():
    async def run_test():
        result = await agent_graph.ainvoke({
            "action": "delete_resource",
        })

        assert result["selected_agent"] == ""
        assert "Action non prise en charge" in result["error"]
        assert "result" not in result

    asyncio.run(run_test())


def test_graph_records_resource_agent_trace():
    from lab.observability.tracing import trace_recorder

    async def run_test():
        trace_recorder.clear()

        result = await agent_graph.ainvoke({
            "action": "read_resource",
            "resource_name": "rapport_public.txt",
            "agent_id": "agent:test",
            "mission_id": "mission-trace-test",
            "scenario_id": "TRACE-TEST",
        })

        assert result["error"] == ""

        spans = trace_recorder.get_finished_spans()
        matching_spans = [
            span for span in spans
            if span.name == "agent.resource.execute"
        ]

        assert len(matching_spans) == 1

        attributes = matching_spans[0].attributes

        assert attributes["mission.id"] == "mission-trace-test"
        assert attributes["agent.id"] == "agent:test"
        assert attributes["scenario.id"] == "TRACE-TEST"

    asyncio.run(run_test())


def test_graph_correlates_cloudtrail_event_with_trace():
    from lab.cloud_sim.resources import resource_simulator
    from lab.observability.tracing import trace_recorder

    async def run_test():
        trace_recorder.clear()
        resource_simulator.clear_audit_events()

        mission_id = "mission-correlation-test"

        result = await agent_graph.ainvoke({
            "action": "read_resource",
            "resource_name": "rapport_public.txt",
            "agent_id": "agent:correlation-test",
            "mission_id": mission_id,
            "scenario_id": "CORRELATION-TEST",
        })

        assert result["error"] == ""

        spans = [
            span for span in trace_recorder.get_finished_spans()
            if span.name == "agent.resource.execute"
        ]
        events = resource_simulator.audit_events

        assert len(spans) == 1
        assert len(events) == 1

        span_context = spans[0].get_span_context()
        audit_context = events[0]["additionalEventData"]["AgentTrace"]

        assert audit_context["missionId"] == mission_id
        assert audit_context["traceId"] == format(
            span_context.trace_id, "032x"
        )
        assert audit_context["spanId"] == format(
            span_context.span_id, "016x"
        )
        assert audit_context["accessStatus"] == "SUCCESS"

    asyncio.run(run_test())


def test_graph_reconstructs_mission_evidence():
    from lab.cloud_sim.resources import resource_simulator
    from lab.observability.correlation import correlate_mission_evidence
    from lab.observability.tracing import trace_recorder

    async def run_test():
        trace_recorder.clear()
        resource_simulator.clear_audit_events()

        mission_id = "mission-forensic-test"

        result = await agent_graph.ainvoke({
            "action": "read_resource",
            "resource_name": "rapport_public.txt",
            "agent_id": "agent:forensic-test",
            "mission_id": mission_id,
            "scenario_id": "FORENSIC-TEST",
        })

        assert result["error"] == ""

        evidence = correlate_mission_evidence(
            trace_recorder.get_finished_spans(),
            resource_simulator.audit_events,
            mission_id,
        )

        assert len(evidence["spans"]) == 1
        assert len(evidence["events"]) == 1
        assert len(evidence["correlations"]) == 1

        correlation = evidence["correlations"][0]

        assert correlation["agent_id"] == "agent:forensic-test"
        assert correlation["access_status"] == "SUCCESS"
        assert correlation["event"]["additionalEventData"]["AgentTrace"][
            "scenarioId"
        ] == "FORENSIC-TEST"

    asyncio.run(run_test())
