"""Forensic evidence aggregation for AgentTrace M6."""

from typing import Any

from backend.app.modules.delegation.service import delegation_service
from lab.observability.tracing import trace_recorder
from lab.observability.correlation import correlate_mission_evidence
from lab.audit.persistence import load_mission_evidence
from lab.audit.decisions import decision_audit_store
from lab.detection.events import detection_event_store
from lab.cloud_sim.resources import resource_simulator


def build_forensic_report(
    mission_id: str,
    persisted_evidence: dict[str, list[dict]] | None = None,
) -> dict[str, Any]:
    """Build a mission-scoped forensic report with correlated evidence."""

    if not isinstance(mission_id, str) or not mission_id.strip():
        raise ValueError("mission_id must not be empty.")

    mission_id = mission_id.strip()

    persisted = (
        persisted_evidence
        if persisted_evidence is not None
        else load_mission_evidence(mission_id)
    )

    if persisted is not None:
        spans = persisted["spans"]
        decisions = persisted["decisions"]
        detections = persisted["detections"]
        cloudtrail_events = persisted["cloudtrail_events"]
    else:
        spans = [
            span
            for span in trace_recorder.get_finished_spans()
            if span.attributes.get("mission.id") == mission_id
        ]

        decisions = [
            event
            for event in decision_audit_store.events
            if event.get("mission_id") == mission_id
        ]

        detections = [
            event
            for event in detection_event_store.events
            if event.get("mission_id") == mission_id
        ]

        cloudtrail_events = [
            event
            for event in resource_simulator.audit_events
            if (
                event.get("additionalEventData", {})
                .get("AgentTrace", {})
                .get("missionId") == mission_id
            )
        ]

    delegation_graph = delegation_service.get_delegation_graph(
        mission_id
    )

    correlation = correlate_mission_evidence(
        spans=spans,
        events=cloudtrail_events,
        mission_id=mission_id,
        delegation_graph=delegation_graph,
    )

    delegation_graph_data = {
        "nodes": [
            {
                "id": str(node_id),
                "name": str(attributes.get("name") or node_id),
                "owner": str(attributes.get("owner") or ""),
                "is_root": bool(attributes.get("is_root", False)),
            }
            for node_id, attributes in delegation_graph.nodes(data=True)
        ],
        "edges": [
            {
                "source": str(source),
                "target": str(target),
                "delegation_id": str(attributes.get("delegation_id") or ""),
                "mission_id": str(attributes.get("mission_id") or ""),
                "delegated_permissions": (
                    list(attributes.get("delegated_permissions") or [])
                    if not isinstance(attributes.get("delegated_permissions"), str)
                    else [attributes["delegated_permissions"]]
                ),
                "is_active": bool(attributes.get("is_active", False)),
            }
            for source, target, attributes in delegation_graph.edges(data=True)
        ],
    }

    return {
        "mission_id": mission_id,
        "delegation_graph": delegation_graph_data,
        "spans": spans,
        "decisions": decisions,
        "detections": detections,
        "cloudtrail_events": cloudtrail_events,
        "correlations": correlation["correlations"],
        "agent_chains": correlation["agent_chains"],
        "delegation_validation_performed": (
            correlation["delegation_validation_performed"]
        ),
        "verified_agent_chains": correlation["verified_agent_chains"],
        "unverified_agent_chains": correlation["unverified_agent_chains"],
        "incidents": correlation["incidents"],
    }
