from fastapi import APIRouter, Depends, HTTPException, status

from backend.app.modules.approvals.security import (
    require_human_approval_token,
)
from backend.app.modules.identity.schemas import AgentCreate
from backend.app.modules.identity.service import agent_registry
from backend.app.modules.identity.token_service import mission_token_service
from backend.app.modules.delegation.service import delegation_service
from backend.app.modules.intent.service import intent_compiler_service
from backend.app.modules.missions.schemas import (
    MissionBootstrapRequest,
    MissionBootstrapResponse,
)

router = APIRouter(prefix="/missions", tags=["Mission Management"])


@router.post(
    "/bootstrap",
    response_model=MissionBootstrapResponse,
    status_code=status.HTTP_201_CREATED,
)
def bootstrap_mission(
    data: MissionBootstrapRequest,
    reviewer_id: str = Depends(require_human_approval_token),
):
    mission_id = data.mission_id.strip()

    if not mission_id:
        raise HTTPException(status_code=422, detail="Mission ID cannot be empty")

    if mission_id in delegation_service.mission_roots:
        raise HTTPException(
            status_code=409,
            detail="Mission already initialized",
        )

    if not set(data.permissions).issubset(set(data.allowed_tools)):
        raise HTTPException(
            status_code=403,
            detail="Mission permissions exceed agent allowed tools",
        )

    # M3 compile la demande une seule fois, avant d'emettre le jeton.
    compilation = intent_compiler_service.compile(
        user_request=data.user_request,
        mode="deterministic",
        mission={
            "mission_id": mission_id,
            "scope": data.permissions,
            "constraints": {
                "resources": data.resources,
                "actions": data.actions,
                "max_depth": 3,
            },
        },
    )

    if compilation["decision"] != "COMPILED":
        raise HTTPException(status_code=422, detail="Intent not compiled")

    compiled = compilation["constraints"]

    agent = agent_registry.create_agent(
        AgentCreate(
            name=data.agent_name,
            owner=data.owner,
            allowed_tools=data.allowed_tools,
        )
    )

    delegation_service.register_mission_root(mission_id, agent.id)

    token = mission_token_service.create_token(
        agent_id=agent.id,
        mission_id=mission_id,
        permissions=compiled["scope"],
        constraints=compiled["constraints"],
        user_subject=f"user:{reviewer_id}",
    )

    return MissionBootstrapResponse(
        mission_id=mission_id,
        agent_id=str(agent.id),
        access_token=token,
    )
