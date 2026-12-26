import pytest

from lab.observability.tracing import trace_recorder
from lab.audit.decisions import (
    decision_audit_store,
    record_decision,
)
from lab.detection.events import (
    detection_event_store,
    emit_detection_event,
)
from lab.cloud_sim.resources import resource_simulator
from lab.cloud_sim.cloudtrail import create_resource_access_event


@pytest.fixture(autouse=True)
def clean_stores():
    trace_recorder.clear()
    decision_audit_store.clear()
    detection_event_store.clear()
    resource_simulator.clear_audit_events()

    yield

    trace_recorder.clear()
    decision_audit_store.clear()
    detection_event_store.clear()
    resource_simulator.clear_audit_events()


def create_evidence(mission_id: str):
    with trace_recorder.start_span(
        "agent.execute",
        mission_id=mission_id,
        agent_id="agent-parent",
    ):
        pass

    record_decision(
        agent_id="agent-parent",
        mission_id=mission_id,
        hop=0,
        mode="B3",
        tool="read_resource",
        resource="rapport_public.txt",
        action="read",
        outcome="ALLOW",
        rule_id="R1",
        reason="Access authorized",
    )

    emit_detection_event(
        event_type="unauthorized_access",
        event_outcome="blocked",
        agent_id="agent-parent",
        mission_id=mission_id,
        reason_code="UNAUTHORIZED_RESOURCE",
    )

    resource_simulator._audit_events.append(
        create_resource_access_event(
            agent_id="agent-parent",
            mission_id=mission_id,
            requested_resource="rapport_public.txt",
            accessed_resource="rapport_public.txt",
            success=True,
        )
    )


def test_report_contains_all_mission_evidence():
    from lab.forensics.service import build_forensic_report

    create_evidence("mission-001")

    report = build_forensic_report("mission-001")

    assert report["mission_id"] == "mission-001"
    assert len(report["spans"]) == 1
    assert len(report["decisions"]) == 1
    assert len(report["detections"]) == 1
    assert len(report["cloudtrail_events"]) == 1


def test_report_isolates_missions():
    from lab.forensics.service import build_forensic_report

    create_evidence("mission-001")
    create_evidence("mission-002")

    report = build_forensic_report("mission-001")

    assert report["mission_id"] == "mission-001"
    assert len(report["spans"]) == 1
    assert len(report["decisions"]) == 1
    assert len(report["detections"]) == 1
    assert len(report["cloudtrail_events"]) == 1

    assert report["decisions"][0]["mission_id"] == "mission-001"
    assert report["detections"][0]["mission_id"] == "mission-001"


def test_building_report_does_not_delete_global_evidence():
    from lab.forensics.service import build_forensic_report

    create_evidence("mission-001")
    create_evidence("mission-002")

    before_decisions = len(decision_audit_store.events)
    before_detections = len(detection_event_store.events)
    before_cloudtrail = len(resource_simulator.audit_events)
    before_spans = len(trace_recorder.get_finished_spans())

    build_forensic_report("mission-001")

    assert len(decision_audit_store.events) == before_decisions
    assert len(detection_event_store.events) == before_detections
    assert len(resource_simulator.audit_events) == before_cloudtrail
    assert len(trace_recorder.get_finished_spans()) == before_spans


def test_empty_mission_returns_empty_evidence():
    from lab.forensics.service import build_forensic_report

    report = build_forensic_report("mission-empty")

    assert report["mission_id"] == "mission-empty"
    assert report["spans"] == []
    assert report["decisions"] == []
    assert report["detections"] == []
    assert report["cloudtrail_events"] == []


def test_empty_mission_id_is_rejected():
    from lab.forensics.service import build_forensic_report

    with pytest.raises(ValueError):
        build_forensic_report("")


def test_report_correlates_scope_incident_with_responsible_agent():
    from lab.forensics.service import build_forensic_report

    mission_id = "mission-scope-001"
    agent_id = "agent:resource"

    with trace_recorder.start_span(
        "agent.resource.execute",
        mission_id=mission_id,
        agent_id=agent_id,
    ):
        pass

    span = next(
        span
        for span in trace_recorder.get_finished_spans()
        if span.attributes.get("mission.id") == mission_id
    )

    context = span.get_span_context()

    trace_id = format(context.trace_id, "032x")
    span_id = format(context.span_id, "016x")

    resource_simulator._audit_events.append(
        create_resource_access_event(
            agent_id=agent_id,
            mission_id=mission_id,
            requested_resource="rapport_public.txt",
            accessed_resource="confidentiel.txt",
            success=True,
            trace_id=trace_id,
            span_id=span_id,
        )
    )

    report = build_forensic_report(mission_id)

    assert len(report["correlations"]) == 1
    assert len(report["incidents"]) == 1

    incident = report["incidents"][0]

    assert incident["incident_type"] == "RESOURCE_SCOPE_EXCEEDED"
    assert incident["agent_id"] == agent_id
    assert incident["requested_resource"] == "rapport_public.txt"
    assert incident["accessed_resource"] == "confidentiel.txt"
    assert incident["access_status"] == "SUCCESS"
    assert incident["attribution_status"] == "HOP_UNRESOLVED"


def test_report_attributes_scope_incident_through_delegation_chain(
    monkeypatch,
):
    from backend.app.modules.identity.schemas import AgentCreate
    from backend.app.modules.identity.service import AgentRegistry
    from backend.app.modules.delegation.schemas import DelegationCreate
    from backend.app.modules.delegation.service import DelegationService
    from lab.forensics.service import build_forensic_report

    mission_id = "mission-forensic-chain"

    registry = AgentRegistry()

    parent = registry.create_agent(
        AgentCreate(
            name="Forensic Parent",
            owner="Security Team",
            allowed_tools=["s3.read"],
        )
    )

    child = registry.create_agent(
        AgentCreate(
            name="Forensic Child",
            owner="Security Team",
            allowed_tools=["s3.read"],
        )
    )

    monkeypatch.setattr(
        "backend.app.modules.delegation.service.agent_registry",
        registry,
    )

    service = DelegationService()
    service.register_mission_root(
        mission_id=mission_id,
        agent_id=parent.id,
    )

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id=mission_id,
            delegated_permissions=["s3.read"],
        )
    )

    monkeypatch.setattr(
        "lab.forensics.service.delegation_service",
        service,
    )

    # Span parent -> span child, dans le même contexte de trace.
    with trace_recorder.start_span(
        "agent.parent.execute",
        mission_id=mission_id,
        agent_id=str(parent.id),
    ):
        with trace_recorder.start_span(
            "agent.child.execute",
            mission_id=mission_id,
            agent_id=str(child.id),
        ) as child_span:
            context = child_span.get_span_context()

    resource_simulator._audit_events.append(
        create_resource_access_event(
            agent_id=str(child.id),
            mission_id=mission_id,
            requested_resource="rapport_public.txt",
            accessed_resource="confidentiel.txt",
            success=True,
            trace_id=format(context.trace_id, "032x"),
            span_id=format(context.span_id, "016x"),
        )
    )

    report = build_forensic_report(mission_id)

    assert len(report["agent_chains"]) == 1
    assert report["agent_chains"][0] == [
        str(parent.id),
        str(child.id),
    ]

    assert report["delegation_validation_performed"] is True
    assert report["verified_agent_chains"] == report["agent_chains"]
    assert report["unverified_agent_chains"] == []

    assert len(report["incidents"]) == 1

    incident = report["incidents"][0]

    assert incident["agent_id"] == str(child.id)
    assert incident["hop_index"] == 2
    assert incident["parent_agent_id"] == str(parent.id)
    assert incident["attribution_status"] == "ATTRIBUTED"
    assert incident["delegation_chain_verified"] is True
