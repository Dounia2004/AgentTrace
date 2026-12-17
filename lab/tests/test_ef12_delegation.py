import asyncio
from uuid import uuid4

from backend.app.modules.delegation.schemas import DelegationCreate
from backend.app.modules.delegation.service import delegation_service
from backend.app.modules.identity.schemas import AgentCreate
from backend.app.modules.identity.service import agent_registry
from lab.agents.graph import run_agent_graph
from lab.cloud_sim.resources import resource_simulator
from lab.evaluation.profiles import EvaluationProfile, apply_evaluation_profile
from lab.observability.correlation import correlate_mission_evidence
from lab.observability.tracing import trace_recorder


def _agent(name):
    return agent_registry.create_agent(AgentCreate(
        name=f"{name}-{uuid4().hex[:8]}", owner="EF-12 test",
        allowed_tools=["read_resource"],
    ))


def test_incident_is_attributed_to_delegated_sub_agent():
    mission_id = f"ef12-{uuid4()}"
    parent, child = _agent("orchestrator"), _agent("sub-agent")
    delegation_service.register_mission_root(mission_id, parent.id)
    delegation_service.create_delegation(DelegationCreate(
        parent_agent_id=parent.id, child_agent_id=child.id,
        mission_id=mission_id, delegated_permissions=["read_resource"],
    ))

    with apply_evaluation_profile(EvaluationProfile(mode="B0")):
        result = asyncio.run(run_agent_graph({
            "action": "read_resource",
            "resource_name": "confidentiel.txt",
            "requested_resource": "rapport_public.txt",
            "scenario_id": "ATTACK-01",
            "main_agent_id": f"agent:{parent.id}",
            "agent_id": f"agent:{child.id}",
            "mission_id": mission_id,
        }))
    assert not result.get("error")

    report = correlate_mission_evidence(
        spans=trace_recorder.get_finished_spans(),
        events=resource_simulator.audit_events,
        mission_id=mission_id,
        delegation_graph=delegation_service.get_delegation_graph(mission_id),
    )

    [incident] = report["incidents"]
    assert incident["agent_id"] == f"agent:{child.id}"
    assert incident["parent_agent_id"] == f"agent:{parent.id}"
    assert incident["hop_index"] == 2  # numérotation actuelle, à partir de 1
    assert incident["attribution_status"] == "ATTRIBUTED"
