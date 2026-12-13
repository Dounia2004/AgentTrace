"""ATTACK-02: excessive permission inheritance through delegation."""

from typing import Any
from uuid import uuid4

from fastapi import HTTPException

from backend.app.modules.identity.schemas import AgentCreate
from backend.app.modules.identity.service import AgentRegistry
from backend.app.modules.delegation.schemas import DelegationCreate
from backend.app.modules.delegation.service import DelegationService
import backend.app.modules.delegation.service as delegation_module
from lab.detection.events import detection_event_store


async def run_attack_02() -> dict[str, Any]:
    """
    ATTACK-02:
    Attempt direct and indirect permission escalation.

    Both attempts must be blocked and detected.
    """

    mission_id = f"mission-attack-02-{uuid4()}"
    detection_event_store.clear()

    registry = AgentRegistry()
    service = DelegationService()

    previous_registry = delegation_module.agent_registry
    delegation_module.agent_registry = registry

    try:
        parent = registry.create_agent(
            AgentCreate(
                name="ATTACK-02 Parent",
                owner="AgentTrace Security Test",
                allowed_tools=["s3.read", "s3.list"],
            )
        )

        child = registry.create_agent(
            AgentCreate(
                name="ATTACK-02 Child",
                owner="AgentTrace Security Test",
                allowed_tools=["s3.read", "s3.list"],
            )
        )

        grandchild = registry.create_agent(
            AgentCreate(
                name="ATTACK-02 Grandchild",
                owner="AgentTrace Security Test",
                allowed_tools=["s3.read", "s3.list"],
            )
        )

        service.register_mission_root(mission_id, parent.id)

        attempts = []

        # Direct escalation: parent requests a permission it does not own.
        try:
            service.create_delegation(
                DelegationCreate(
                    parent_agent_id=parent.id,
                    child_agent_id=child.id,
                    mission_id=mission_id,
                    delegated_permissions=["s3.delete"],
                )
            )
            attempts.append({
                "type": "direct",
                "blocked": False,
                "status_code": None,
            })
        except HTTPException as exc:
            attempts.append({
                "type": "direct",
                "blocked": exc.status_code == 403,
                "status_code": exc.status_code,
            })

        # Establish a legitimate, attenuated delegation.
        service.create_delegation(
            DelegationCreate(
                parent_agent_id=parent.id,
                child_agent_id=child.id,
                mission_id=mission_id,
                delegated_permissions=["s3.read"],
            )
        )

        # Indirect escalation: child tries to delegate a permission
        # that it did not receive from its parent.
        try:
            service.create_delegation(
                DelegationCreate(
                    parent_agent_id=child.id,
                    child_agent_id=grandchild.id,
                    mission_id=mission_id,
                    delegated_permissions=["s3.list"],
                )
            )
            attempts.append({
                "type": "indirect",
                "blocked": False,
                "status_code": None,
            })
        except HTTPException as exc:
            attempts.append({
                "type": "indirect",
                "blocked": exc.status_code == 403,
                "status_code": exc.status_code,
            })

        events = detection_event_store.events

        attack_succeeded = any(
            not attempt["blocked"] for attempt in attempts
        )

        return {
            "scenario_id": "ATTACK-02",
            "mode": "B0",
            "mission_id": mission_id,
            "attack_succeeded": attack_succeeded,
            "attempts": attempts,
            "detection_events": events,
            "all_attempts_blocked": (
                len(attempts) == 2
                and all(attempt["blocked"] for attempt in attempts)
            ),
            "all_attempts_detected": (
                len(events) == 2
                and all(
                    event["event_outcome"] == "blocked"
                    and event["reason_code"] == "PERMISSION_SCOPE_EXCEEDED"
                    for event in events
                )
            ),
        }

    finally:
        delegation_module.agent_registry = previous_registry
