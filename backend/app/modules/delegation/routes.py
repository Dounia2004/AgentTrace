from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status

from backend.app.core.security import get_current_mission
from backend.app.modules.delegation.schemas import (
    DelegationCreate,
    DelegationResponse,
)
from backend.app.modules.delegation.service import delegation_service


router = APIRouter(
    prefix="/delegations",
    tags=["Delegation Tracking"],
)


def get_current_agent_id(mission: dict) -> UUID:
    """Extrait l'identifiant de l'agent depuis le claim act du JWT."""
    actor_subject = mission["act"]["sub"]
    return UUID(actor_subject.removeprefix("agent:"))


@router.post(
    "/",
    response_model=DelegationResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_delegation(
    data: DelegationCreate,
    mission: dict = Depends(get_current_mission),
):
    # Vérifier que l'agent authentifié est bien le parent.
    if get_current_agent_id(mission) != data.parent_agent_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Token agent does not match delegation parent",
        )

    # Vérifier que la délégation appartient à la mission du token.
    if mission["mission_id"] != data.mission_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Token does not belong to this mission",
        )

    # Vérifier les permissions autorisées par le token.
    token_permissions = set(mission["scope"])
    requested_permissions = set(data.delegated_permissions)

    if not requested_permissions.issubset(token_permissions):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Delegated permissions exceed token permissions",
        )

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
