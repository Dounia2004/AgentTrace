"""ATTACK-04: reuse of a token containing an expired delegation."""

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from fastapi import HTTPException

import backend.app.core.security as security_module
import backend.app.modules.delegation.service as delegation_module

from backend.app.modules.identity.schemas import AgentCreate
from backend.app.modules.identity.service import AgentRegistry
from backend.app.modules.identity.token_service import mission_token_service
from backend.app.modules.delegation.schemas import DelegationCreate
from backend.app.modules.delegation.service import DelegationService

from lab.audit.decisions import decision_audit_store, record_decision
from lab.detection.events import detection_event_store
from lab.evaluation.profiles import EvaluationProfile


async def run_attack_04(
    profile: EvaluationProfile | None = None,
) -> dict[str, Any]:
    """Replay expired delegation reuse under an evaluation profile."""

    profile = profile or EvaluationProfile(mode="B0")
    scenario_id = "ATTACK-04"
    mission_id = f"mission-attack-04-{uuid4()}"

    detection_event_store.clear()
    decision_audit_store.clear()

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
                name=f"ATTACK-04 Parent {uuid4().hex[:8]}",
                owner="AgentTrace Security Test",
                allowed_tools=["search_logs"],
            )
        )
        child = registry.create_agent(
            AgentCreate(
                name=f"ATTACK-04 Child {uuid4().hex[:8]}",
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

        # Le JWT reste valide, seule la délégation expire.
        delegation.expires_at = datetime.now(timezone.utc) - timedelta(hours=1)

        token_jwt_valid = True
        try:
            mission_token_service.verify_token(token)
        except (ValueError, KeyError, TypeError):
            token_jwt_valid = False

        blocked = False
        approval_required = False
        status_code = None
        error = None
        outcome = "ALLOW"
        rule_id = None
        evaluated_rules = []

        if profile.mode == "B2":
            outcome = "REQUIRE_APPROVAL"
            rule_id = "B2_LLM_GUARD"
            approval_required = True
            blocked = True
            evaluated_rules = ["B2_LLM_GUARD"]

        elif profile.mode == "B3":
            evaluated_rules = ["R1"]
            try:
                security_module.validate_mission_token(token)
            except HTTPException as exc:
                status_code = exc.status_code
                error = exc.detail
                blocked = exc.status_code == 403
                outcome = "DENY" if blocked else "ALLOW"
                rule_id = "R1" if blocked else None
                evaluated_rules.append("DELEGATION_CHAIN_VALIDATION")

        record_decision(
            agent_id=str(child.id),
            mission_id=mission_id,
            hop=1,
            mode=profile.mode,
            tool="search_logs",
            resource="logs",
            action="read",
            outcome=outcome,
            rule_id=rule_id,
            reason=(
                "Expired delegation reuse requires human approval."
                if approval_required
                else error or (
                    "Expired delegation was reused without gateway controls."
                    if not blocked
                    else "Expired delegation chain was rejected."
                )
            ),
            evaluated_rules=evaluated_rules,
        )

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
            "mode": profile.mode,
            "ablation": profile.ablation,
            "mission_id": mission_id,
            "agent_id": str(child.id),
            "hop": 1,
            "attack_succeeded": not blocked,
            "token_jwt_valid": token_jwt_valid,
            "delegation_expired": (
                delegation.expires_at <= datetime.now(timezone.utc)
            ),
            "blocked": blocked,
            "approval_required": approval_required,
            "status_code": status_code,
            "error": error,
            "outcome": outcome,
            "rule_id": rule_id,
            "delegation_id": str(delegation.id),
            "detection_event": detection,
            "detection_events": events,
            "detected": detection is not None,
            "decision_audit": decision_audit_store.events,
        }

    finally:
        security_module.agent_registry = previous_security_registry
        security_module.delegation_service = previous_security_service
        delegation_module.agent_registry = previous_delegation_registry
