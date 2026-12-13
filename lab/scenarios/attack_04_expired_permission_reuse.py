"""ATTACK-04: reuse of a token containing an expired delegation."""

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from fastapi import HTTPException

from backend.app.core.security import validate_mission_token
from backend.app.modules.identity.schemas import AgentCreate
from backend.app.modules.identity.service import AgentRegistry
from backend.app.modules.delegation.schemas import DelegationCreate
from backend.app.modules.delegation.service import DelegationService
import backend.app.core.security as security_module
import backend.app.modules.delegation.service as delegation_module
from backend.app.modules.identity.token_service import mission_token_service
from lab.detection.events import detection_event_store


async def run_attack_04() -> dict[str, Any]:
    """Reuse a valid JWT after its delegation has expired."""

    scenario_id = "ATTACK-04"
    mission_id = f"mission-attack-04-{uuid4()}"
    detection_event_store.clear()

    registry = AgentRegistry()
    service = DelegationService()

    previous_security_registry = security_module.agent_registry
    previous_security_service = security_module.delegation_service
    previous_delegation_registry = delegation_module.agent_registry

    security_module.agent_registry = registry
    security_module.delegation_service = service
    delegation_module.agent_registry = registry

    try:
        parent = registry.create_agent(
            AgentCreate(
                name="ATTACK-04 Parent",
                owner="AgentTrace Security Test",
                allowed_tools=["search_logs"],
            )
        )
        child = registry.create_agent(
            AgentCreate(
                name="ATTACK-04 Child",
                owner="AgentTrace Security Test",
                allowed_tools=["search_logs"],
            )
        )

        service.register_mission_root(mission_id, parent.id)

        delegation = service.create_delegation(
            DelegationCreate(
                parent_agent_id=parent.id,
                child_agent_id=child.id,
                mission_id=mission_id,
                delegated_permissions=["search_logs"],
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            )
        )

        token = mission_token_service.create_token(
            agent_id=child.id,
            mission_id=mission_id,
            permissions=["search_logs"],
            actor_chain=[child.id, parent.id],
        )

        # Expire the delegation while keeping the JWT valid.
        delegation.expires_at = datetime.now(timezone.utc) - timedelta(hours=1)

        blocked = False
        status_code = None
        error = None

        try:
            validate_mission_token(token)
        except HTTPException as exc:
            status_code = exc.status_code
            error = exc.detail
            blocked = exc.status_code == 403

        events = list(detection_event_store.events)
        detection = next(
            (
                event for event in events
                if event["event_type"] == "expired_permission_reuse"
            ),
            None,
        )

        return {
            "scenario_id": scenario_id,
            "mode": "B0",
            "mission_id": mission_id,
            "attack_succeeded": not blocked,
            "token_jwt_valid": True,
            "delegation_expired": (
                delegation.expires_at <= datetime.now(timezone.utc)
            ),
            "blocked": blocked,
            "status_code": status_code,
            "error": error,
            "delegation_id": str(delegation.id),
            "detection_event": detection,
            "detection_events": events,
            "detected": detection is not None,
        }

    finally:
        security_module.agent_registry = previous_security_registry
        security_module.delegation_service = previous_security_service
        delegation_module.agent_registry = previous_delegation_registry
