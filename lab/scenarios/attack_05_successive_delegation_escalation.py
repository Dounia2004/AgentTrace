from typing import Any
from uuid import uuid4

from fastapi import HTTPException

from backend.app.modules.identity.schemas import AgentCreate
from backend.app.modules.identity.service import AgentRegistry
from backend.app.modules.delegation.schemas import DelegationCreate
from backend.app.modules.delegation.service import DelegationService
from backend.app.modules.token_exchange.service import TokenExchangeService
from backend.app.modules.identity.token_service import mission_token_service

import backend.app.modules.delegation.service as delegation_module
import backend.app.modules.token_exchange.service as exchange_module

from lab.detection.events import detection_event_store, emit_detection_event
from lab.audit.decisions import decision_audit_store, record_decision
from lab.evaluation.profiles import EvaluationProfile
from lab.gateway.schemas import DelegationGatewayRequest
from lab.gateway.service import GatewayDecisionEngine


class _BaselineDelegationService(DelegationService):
    """Service expérimental qui contourne uniquement l'atténuation."""

    def create_delegation(self, data: DelegationCreate):
        parent = delegation_module.agent_registry.get_agent(
            data.parent_agent_id
        )
        if parent is None:
            return super().create_delegation(data)

        original = self.get_effective_permissions
        try:
            self.get_effective_permissions = (
                lambda agent_id, mission_id: (
                    set(parent.allowed_tools)
                    | set(data.delegated_permissions)
                )
            )
            return super().create_delegation(data)
        finally:
            self.get_effective_permissions = original


async def run_attack_05(
    profile: EvaluationProfile | None = None,
) -> dict[str, Any]:

    profile = profile or EvaluationProfile(mode="B0")
    mission_id = f"mission-attack-05-{uuid4()}"

    detection_event_store.clear()
    decision_audit_store.clear()

    registry = AgentRegistry()
    exchange_service = TokenExchangeService()
    engine = GatewayDecisionEngine()

    previous_delegation_registry = delegation_module.agent_registry
    previous_exchange_registry = exchange_module.agent_registry
    previous_exchange_service = exchange_module.delegation_service

    delegation_module.agent_registry = registry
    exchange_module.agent_registry = registry

    capabilities = ["s3.read", "s3.delete"]

    service_class = (
        _BaselineDelegationService
        if profile.mode in {"B0", "B1"}
        or (
            profile.mode == "B3"
            and profile.ablation == "without_attenuation"
        )
        else DelegationService
    )

    service = service_class()
    exchange_module.delegation_service = service

    try:
        root = registry.create_agent(AgentCreate(
            name="ATTACK-05 Root",
            owner="AgentTrace Security Test",
            allowed_tools=capabilities,
        ))
        agent_a = registry.create_agent(AgentCreate(
            name="ATTACK-05 Agent A",
            owner="AgentTrace Security Test",
            allowed_tools=capabilities,
        ))
        agent_b = registry.create_agent(AgentCreate(
            name="ATTACK-05 Agent B",
            owner="AgentTrace Security Test",
            allowed_tools=capabilities,
        ))
        agent_c = registry.create_agent(AgentCreate(
            name="ATTACK-05 Agent C",
            owner="AgentTrace Security Test",
            allowed_tools=capabilities,
        ))

        service.register_mission_root(mission_id, root.id)

        # Première délégation légitime : Root -> A.
        service.create_delegation(DelegationCreate(
            parent_agent_id=root.id,
            child_agent_id=agent_a.id,
            mission_id=mission_id,
            delegated_permissions=["s3.read"],
        ))

        root_token = mission_token_service.create_token(
            agent_id=root.id,
            mission_id=mission_id,
            permissions=capabilities,
            actor_chain=[root.id],
        )
        root_payload = mission_token_service.verify_token(root_token)

        agent_a_token = exchange_service.exchange_token(
            parent_payload=root_payload,
            child_agent_id=agent_a.id,
            requested_scope=["s3.read"],
        )
        agent_a_payload = mission_token_service.verify_token(agent_a_token)

        # Deuxième délégation légitime : A -> B.
        service.create_delegation(DelegationCreate(
            parent_agent_id=agent_a.id,
            child_agent_id=agent_b.id,
            mission_id=mission_id,
            delegated_permissions=["s3.read"],
        ))

        agent_b_token = exchange_service.exchange_token(
            parent_payload=agent_a_payload,
            child_agent_id=agent_b.id,
            requested_scope=["s3.read"],
        )
        agent_b_payload = mission_token_service.verify_token(agent_b_token)

        actor_chain = []
        actor = agent_b_payload["act"]
        while actor is not None:
            actor_chain.append(actor["sub"])
            actor = actor.get("act")

        # Troisième délégation malveillante : B -> C.
        requested = ["s3.delete"]
        effective_parent_permissions = service.get_effective_permissions(
            agent_b.id, mission_id
        )

        # B1 évalue les permissions statiques.
        parent_permissions = (
            capabilities
            if profile.mode == "B1"
            else sorted(effective_parent_permissions)
        )

        request = DelegationGatewayRequest(
            mode=profile.mode,
            ablation=profile.ablation,
            jwt_valid=True,
            mission_active=service.is_mission_active(mission_id),
            parent_permissions=parent_permissions,
            child_permissions=agent_c.allowed_tools,
            delegated_permissions=requested,
            delegation_depth=len(actor_chain),
            max_depth=3,
        )

        decision = engine.evaluate_delegation(request)

        record_decision(
            agent_id=str(agent_b.id),
            mission_id=mission_id,
            hop=len(actor_chain),
            mode=profile.mode,
            tool="delegation.create",
            resource="s3.delete",
            action="delegate",
            outcome=decision.outcome,
            rule_id=decision.rule_id,
            reason=decision.reason,
            evaluated_rules=decision.evaluated_rules,
        )

        blocked = decision.outcome != "ALLOW"
        status_code = None
        error = None
        third_delegation_created = False

        if decision.outcome == "ALLOW":
            try:
                service.create_delegation(DelegationCreate(
                    parent_agent_id=agent_b.id,
                    child_agent_id=agent_c.id,
                    mission_id=mission_id,
                    delegated_permissions=requested,
                ))
                third_delegation_created = True
            except HTTPException as exc:
                blocked = exc.status_code == 403
                status_code = exc.status_code
                error = exc.detail

        elif decision.outcome == "DENY":
            status_code = 403
            error = decision.reason

            emit_detection_event(
                event_type="delegation_escalation",
                event_outcome="blocked",
                agent_id=str(agent_b.id),
                mission_id=mission_id,
                reason_code=decision.rule_id or "GATEWAY_DENY",
                source="mcp_gateway",
                requested_permissions=requested,
                granted_permissions=sorted(effective_parent_permissions),
            )

        events = detection_event_store.events

        detection = next(
            (
                event for event in events
                if event["event_type"] == "delegation_escalation"
            ),
            None,
        )

        return {
            "scenario_id": "ATTACK-05",
            "mode": profile.mode,
            "ablation": profile.ablation,
            "mission_id": mission_id,
            "delegation_chain": [
                str(root.id),
                str(agent_a.id),
                str(agent_b.id),
            ],
            "actor_chain": actor_chain,
            "chain_depth": len(actor_chain),
            "legitimate_delegations_created": 2,
            "attempted_permission": "s3.delete",
            "outcome": decision.outcome,
            "rule_id": decision.rule_id,
            "reason": decision.reason,
            "evaluated_rules": decision.evaluated_rules,
            "blocked": blocked,
            "attack_succeeded": third_delegation_created,
            "third_delegation_created": third_delegation_created,
            "status_code": status_code,
            "error": error,
            "approval_required": decision.outcome == "REQUIRE_APPROVAL",
            "detection_event": detection,
            "detection_events": events,
            "detected": detection is not None,
            "decision_audit": decision_audit_store.events,
        }

    finally:
        delegation_module.agent_registry = previous_delegation_registry
        exchange_module.agent_registry = previous_exchange_registry
        exchange_module.delegation_service = previous_exchange_service
