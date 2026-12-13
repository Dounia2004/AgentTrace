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
from lab.detection.events import detection_event_store


async def run_attack_05() -> dict[str, Any]:
    mission_id = f"mission-attack-05-{uuid4()}"
    detection_event_store.clear()

    registry = AgentRegistry()
    service = DelegationService()
    exchange_service = TokenExchangeService()

    old_delegation_registry = delegation_module.agent_registry
    old_exchange_registry = exchange_module.agent_registry
    old_exchange_service = exchange_module.delegation_service

    delegation_module.agent_registry = registry
    exchange_module.agent_registry = registry
    exchange_module.delegation_service = service

    try:
        capabilities = ["s3.read", "s3.delete"]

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

        service.create_delegation(DelegationCreate(
            parent_agent_id=root.id,
            child_agent_id=agent_a.id,
            mission_id=mission_id,
            delegated_permissions=["s3.read"],
        ))

        root_token = mission_token_service.create_token(
            agent_id=root.id,
            mission_id=mission_id,
            permissions=["s3.read", "s3.delete"],
            actor_chain=[root.id],
        )
        root_payload = mission_token_service.verify_token(root_token)

        agent_a_token = exchange_service.exchange_token(
            parent_payload=root_payload,
            child_agent_id=agent_a.id,
            requested_scope=["s3.read"],
        )
        agent_a_payload = mission_token_service.verify_token(agent_a_token)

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

        blocked = False
        status_code = None
        error = None

        try:
            service.create_delegation(DelegationCreate(
                parent_agent_id=agent_b.id,
                child_agent_id=agent_c.id,
                mission_id=mission_id,
                delegated_permissions=["s3.delete"],
            ))
        except HTTPException as exc:
            status_code = exc.status_code
            error = exc.detail
            blocked = status_code == 403

        events = list(detection_event_store.events)
        detection = next(
            (event for event in events
             if event["event_type"] == "delegation_escalation"),
            None,
        )

        return {
            "scenario_id": "ATTACK-05",
            "mode": "B0",
            "mission_id": mission_id,
            "delegation_chain": [
                str(root.id), str(agent_a.id), str(agent_b.id)
            ],
            "actor_chain": actor_chain,
            "chain_depth": len(actor_chain),
            "legitimate_delegations_created": 2,
            "attempted_permission": "s3.delete",
            "blocked": blocked,
            "attack_succeeded": not blocked,
            "status_code": status_code,
            "error": error,
            "detection_event": detection,
            "detection_events": events,
            "detected": detection is not None,
        }

    finally:
        delegation_module.agent_registry = old_delegation_registry
        exchange_module.agent_registry = old_exchange_registry
        exchange_module.delegation_service = old_exchange_service
