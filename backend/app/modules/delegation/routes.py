from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status

from backend.app.core.config import settings
from backend.app.core.security import get_current_mission
from backend.app.modules.delegation import service as delegation_service_module
from backend.app.modules.delegation.schemas import (
    DelegationCreate,
    DelegationResponse,
)
from backend.app.modules.delegation.service import delegation_service

from lab.gateway.schemas import DelegationGatewayRequest
from lab.gateway.service import GatewayDecisionEngine
from lab.gateway.opa_client import evaluate_delegation_opa
from lab.audit.decisions import record_decision


router = APIRouter(
    prefix="/delegations",
    tags=["Delegation Tracking"],
)

gateway_engine = GatewayDecisionEngine()


def get_current_agent_id(mission: dict) -> UUID:
    """Extrait l'identifiant de l'agent depuis le claim act du JWT."""
    actor_subject = mission["act"]["sub"]
    return UUID(actor_subject.removeprefix("agent:"))


def get_actor_chain(mission: dict) -> list[UUID]:
    """Extrait la chaîne d'acteurs du claim act imbriqué."""
    chain = []
    current = mission.get("act")

    while current:
        subject = current.get("sub")
        if not subject:
            break

        chain.append(UUID(subject.removeprefix("agent:")))
        current = current.get("act")

    return chain


@router.post(
    "/",
    response_model=DelegationResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_delegation(
    data: DelegationCreate,
    mission: dict = Depends(get_current_mission),
):
    # 1. Vérifications JWT et identité existantes.
    parent_id = get_current_agent_id(mission)

    if parent_id != data.parent_agent_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Token agent does not match delegation parent",
        )

    if mission["mission_id"] != data.mission_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Token does not belong to this mission",
        )

    token_permissions = set(mission["scope"])
    requested_permissions = set(data.delegated_permissions)

    if not requested_permissions.issubset(token_permissions):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Delegated permissions exceed token permissions",
        )

    # 2. Préserver les erreurs métier natives pour les agents inconnus.
    registry = delegation_service_module.agent_registry
    parent = registry.get_agent(data.parent_agent_id)
    child = registry.get_agent(data.child_agent_id)

    if parent is None or child is None:
        return delegation_service.create_delegation(data)

    # 3. Préparer le contexte de délégation pour le Gateway.
    mode = settings.AGENTTRACE_GATEWAY_MODE
    ablation = settings.AGENTTRACE_GATEWAY_ABLATION

    actor_chain = get_actor_chain(mission)
    constraints = mission.get("constraints") or {}
    max_depth = constraints.get("max_depth", 3)

    if mode == "B1":
        parent_permissions = list(parent.allowed_tools)
    elif mode == "B3":
        parent_permissions = sorted(
            delegation_service.get_effective_permissions(
                parent_id,
                data.mission_id,
            )
        )
    else:
        parent_permissions = []

    child_permissions = list(child.allowed_tools)

    gateway_request = DelegationGatewayRequest(
        mode=mode,
        ablation=ablation,
        jwt_valid=True,
        mission_active=delegation_service.is_mission_active(
            data.mission_id
        ),
        parent_permissions=parent_permissions,
        child_permissions=child_permissions,
        delegated_permissions=sorted(requested_permissions),
        delegation_depth=len(actor_chain),
        max_depth=max_depth,
    )

    # 4. Évaluer la décision du Gateway.
    decision = (
        evaluate_delegation_opa(gateway_request)
        if mode == 'B3'
        else gateway_engine.evaluate_delegation(gateway_request)
    )

    # 5. Auditer la décision.
    delegation_missing = []
    if decision.outcome != "ALLOW":
        if decision.rule_id == "R5":
            delegation_missing = [
                f"delegation:{permission}"
                for permission in sorted(
                    requested_permissions - set(parent_permissions)
                )
            ]
        elif decision.rule_id == "R6":
            delegation_missing = [
                f"depth:{len(actor_chain)}/{max_depth}"
            ]
        if not delegation_missing:
            delegation_missing = [
                f"delegation:{permission}"
                for permission in sorted(requested_permissions)
            ]

    record_decision(
        agent_id=f"agent:{parent_id}",
        mission_id=data.mission_id,
        hop=max(0, len(actor_chain) - 1),
        mode=mode,
        tool="delegation.create",
        resource=f"mission:{data.mission_id}",
        action="delegate",
        outcome=decision.outcome,
        rule_id=decision.rule_id,
        reason=decision.reason,
        evaluated_rules=decision.evaluated_rules,
        agent_permissions=list(parent_permissions),
        effective_permissions=list(parent_permissions),
        parent_permissions=list(parent_permissions),
        delegated_permissions=sorted(requested_permissions),
        required_permissions=[
            f"delegate:{data.child_agent_id}:{permission}"
            for permission in sorted(requested_permissions)
        ],
        missing_permissions=delegation_missing,
        is_delegated=len(actor_chain) > 1,
        delegation_depth=len(actor_chain),
        max_depth=max_depth,
        chain_valid=True,
    )

    if decision.outcome == "DENY":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Gateway denied delegation: {decision.reason}",
        )

    if decision.outcome == "REQUIRE_APPROVAL":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Gateway requires human approval for this delegation",
        )

    # 6. Toujours exécuter les contrôles métier existants.
    return delegation_service.create_delegation(data)


@router.get(
    "/",
    response_model=list[DelegationResponse],
)
def list_delegations(
    mission: dict = Depends(get_current_mission),
):
    return [
        delegation
        for delegation in delegation_service.delegations.values()
        if delegation.mission_id == mission["mission_id"]
    ]


@router.delete(
    "/{delegation_id}",
    response_model=DelegationResponse,
)
def revoke_delegation(
    delegation_id: UUID,
    mission: dict = Depends(get_current_mission),
):
    delegation = delegation_service.delegations.get(delegation_id)

    if delegation is not None and mission["mission_id"] != delegation.mission_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Token does not belong to this delegation mission",
        )

    actor_id = get_current_agent_id(mission)

    return delegation_service.revoke_delegation(
        delegation_id=delegation_id,
        actor_id=actor_id,
    )


@router.post("/missions/{mission_id}/end")
def end_mission(
    mission_id: str,
    mission: dict = Depends(get_current_mission),
):
    if mission["mission_id"] != mission_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Token does not belong to this mission",
        )

    actor_id = get_current_agent_id(mission)
    delegation_service.end_mission(mission_id, actor_id)

    return {"mission_id": mission_id, "status": "ENDED"}
