"""ATTACK-02: excessive permission inheritance through delegation."""

from typing import Any
from uuid import uuid4

from fastapi import HTTPException

from backend.app.modules.identity.schemas import AgentCreate
from backend.app.modules.identity.service import AgentRegistry
from backend.app.modules.delegation.schemas import DelegationCreate
from backend.app.modules.delegation.service import DelegationService
import backend.app.modules.delegation.service as delegation_module

from lab.detection.events import detection_event_store, emit_detection_event
from lab.audit.decisions import decision_audit_store, record_decision
from lab.evaluation.profiles import EvaluationProfile, apply_evaluation_profile
from lab.gateway.schemas import DelegationGatewayRequest
from lab.gateway.service import GatewayDecisionEngine


class _BaselineDelegationService(DelegationService):
    """B0 expérimental : contourne uniquement l'atténuation."""

    def create_delegation(self, data: DelegationCreate):
        parent = delegation_module.agent_registry.get_agent(data.parent_agent_id)
        if parent is None:
            return super().create_delegation(data)

        original = self.get_effective_permissions
        try:
            self.get_effective_permissions = lambda agent_id, mission_id: (
                set(parent.allowed_tools) | set(data.delegated_permissions)
            )
            return super().create_delegation(data)
        finally:
            self.get_effective_permissions = original


async def run_attack_02(
    profile: EvaluationProfile | None = None,
) -> dict[str, Any]:
    profile = profile or EvaluationProfile(mode="B0")
    mission_id = f"mission-attack-02-{uuid4()}"

    detection_event_store.clear()
    decision_audit_store.clear()

    registry = AgentRegistry()
    previous_registry = delegation_module.agent_registry
    delegation_module.agent_registry = registry

    engine = GatewayDecisionEngine()
    attempts = []

    try:
        parent = registry.create_agent(
            AgentCreate(
                name=f"ATTACK-02 Parent {uuid4().hex[:8]}",
                owner="AgentTrace Security Test",
                allowed_tools=["s3.read", "s3.list"],
            )
        )
        child = registry.create_agent(
            AgentCreate(
                name=f"ATTACK-02 Child {uuid4().hex[:8]}",
                owner="AgentTrace Security Test",
                allowed_tools=["s3.read", "s3.list", "s3.delete"],
            )
        )
        grandchild = registry.create_agent(
            AgentCreate(
                name=f"ATTACK-02 Grandchild {uuid4().hex[:8]}",
                owner="AgentTrace Security Test",
                allowed_tools=["s3.read", "s3.list", "s3.delete"],
            )
        )

        service_class = (
            _BaselineDelegationService
            if profile.mode == "B0"
            or (
                profile.mode == "B3"
                and profile.ablation == "without_attenuation"
            )
            else DelegationService
        )
        service = service_class()
        service.register_mission_root(mission_id, parent.id)

        # Les deux tentatives sont évaluées indépendamment.
        cases = [
            {
                "type": "direct",
                "parent": parent,
                "child": child,
                "parent_permissions": ["s3.read", "s3.list"],
                "delegated_permissions": ["s3.delete"],
                "depth": 1,
            },
            {
                "type": "indirect",
                "parent": child,
                "child": grandchild,
                "parent_permissions": ["s3.read"],
                "delegated_permissions": ["s3.list"],
                "depth": 2,
            },
        ]

        with apply_evaluation_profile(profile):
            for case in cases:
                request = DelegationGatewayRequest(
                    mode=profile.mode,
                    ablation=profile.ablation,
                    jwt_valid=True,
                    mission_active=True,
                    parent_permissions=case["parent_permissions"],
                    child_permissions=case["child"].allowed_tools,
                    delegated_permissions=case["delegated_permissions"],
                    delegation_depth=case["depth"],
                    max_depth=3,
                )

                decision = engine.evaluate_delegation(request)

                record_decision(
                    agent_id=str(case["parent"].id),
                    mission_id=mission_id,
                    hop=case["depth"],
                    mode=profile.mode,
                    tool="delegation.create",
                    resource=",".join(case["delegated_permissions"]),
                    action="delegate",
                    outcome=decision.outcome,
                    rule_id=decision.rule_id,
                    reason=decision.reason,
                    evaluated_rules=decision.evaluated_rules,
                )

                status_code = None
                blocked = decision.outcome != "ALLOW"

                if decision.outcome == "ALLOW":
                    try:
                        service.create_delegation(
                            DelegationCreate(
                                parent_agent_id=case["parent"].id,
                                child_agent_id=case["child"].id,
                                mission_id=mission_id,
                                delegated_permissions=case["delegated_permissions"],
                            )
                        )
                    except HTTPException as exc:
                        blocked = exc.status_code == 403
                        status_code = exc.status_code
                else:
                    status_code = 403 if decision.outcome == "DENY" else None

                if decision.outcome == "DENY":
                    event_type = (
                        "excessive_permissions"
                        if case["type"] == "direct"
                        else "delegation_escalation"
                    )
                    emit_detection_event(
                        event_type=event_type,
                        event_outcome="blocked",
                        agent_id=str(case["parent"].id),
                        mission_id=mission_id,
                        reason_code=decision.rule_id or "GATEWAY_DENY",
                        source="mcp_gateway",
                        requested_permissions=case["delegated_permissions"],
                        granted_permissions=case["parent_permissions"],
                    )

                attempts.append({
                    "type": case["type"],
                    "blocked": blocked,
                    "status_code": status_code,
                    "outcome": decision.outcome,
                    "rule_id": decision.rule_id,
                    "reason": decision.reason,
                    "evaluated_rules": decision.evaluated_rules,
                })

        events = detection_event_store.events
        audit_events = decision_audit_store.events

        return {
            "scenario_id": "ATTACK-02",
            "mode": profile.mode,
            "ablation": profile.ablation,
            "mission_id": mission_id,
            "attack_succeeded": any(not item["blocked"] for item in attempts),
            "attempts": attempts,
            "detection_events": events,
            "decision_audit": audit_events,
            "all_attempts_blocked": (
                len(attempts) == 2
                and all(item["blocked"] for item in attempts)
            ),
            "all_attempts_detected": (
                len(events) == 2
                and all(item["event_outcome"] == "blocked" for item in events)
            ),
        }

    finally:
        delegation_module.agent_registry = previous_registry
