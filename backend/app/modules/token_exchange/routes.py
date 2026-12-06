from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status

from backend.app.core.security import get_current_mission
from backend.app.modules.token_exchange.schemas import (
    TokenExchangeRequest,
    TokenExchangeResponse,
)
from backend.app.modules.token_exchange.service import token_exchange_service

router = APIRouter(prefix="/token", tags=["Token Exchange"])


@router.post("/exchange", response_model=TokenExchangeResponse)
def exchange_token(
    data: TokenExchangeRequest,
    mission: dict = Depends(get_current_mission),
):
    try:
        child_agent_id = UUID(data.child_agent_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid child agent ID",
        )

    access_token = token_exchange_service.exchange_token(
        parent_payload=mission,
        child_agent_id=child_agent_id,
        requested_scope=data.scope,
        requested_constraints=data.constraints,
    )

    return TokenExchangeResponse(access_token=access_token)
