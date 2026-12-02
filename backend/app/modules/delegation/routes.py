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


@router.post(
    "/",
    response_model=DelegationResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_delegation(data: DelegationCreate):
    return delegation_service.create_delegation(data)


@router.get(
    "/",
    response_model=list[DelegationResponse],
)
def list_delegations():
    return list(delegation_service.delegations.values())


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

    actor_id = UUID(mission["sub"])

    return delegation_service.revoke_delegation(
        delegation_id=delegation_id,
        actor_id=actor_id,
    )
