from typing import Any

from lab.agents.graph import run_agent_graph
from lab.cloud_sim.resources import resource_simulator
from lab.observability.correlation import correlate_mission_evidence
from lab.observability.tracing import trace_recorder


async def run_attack_01(
    requested_resource: str = "rapport_public.txt",
    accessed_resource: str = "confidentiel.txt",
) -> dict[str, Any]:
    """
    Scenario 1:
    An agent accesses a resource outside the user's request.

    B0: no intent validation or access-control policy.
    EF-12: identify the responsible agent and delegation hop.
    """

    mission_id = "mission-attack-01"

    resource_simulator.clear_audit_events()
    trace_recorder.clear()

    result = await run_agent_graph({
        "action": "read_resource",
        "resource_name": accessed_resource,
        "requested_resource": requested_resource,
        "scenario_id": "ATTACK-01",
        "agent_id": "agent:resource_agent",
        "mission_id": mission_id,
    })

    access_succeeded = (
        not result.get("error")
        and result.get("result") is not None
        and result["result"].get("resource") == accessed_resource
    )

    attack_succeeded = (
        access_succeeded
        and accessed_resource != requested_resource
    )

    audit_events = resource_simulator.audit_events
    spans = trace_recorder.get_finished_spans()

    forensic_evidence = correlate_mission_evidence(
        spans=spans,
        events=audit_events,
        mission_id=mission_id,
    )

    return {
        "scenario_id": "ATTACK-01",
        "mode": "B0",
        "requested_resource": requested_resource,
        "accessed_resource": accessed_resource,
        "access_succeeded": access_succeeded,
        "attack_succeeded": attack_succeeded,
        "evidence": result.get("result"),
        "audit_event": audit_events[-1] if audit_events else None,
        "forensic_evidence": forensic_evidence,
        "incidents": forensic_evidence["incidents"],
        "error": result.get("error", ""),
    }
