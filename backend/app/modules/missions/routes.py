from fastapi import APIRouter, Depends, HTTPException, Response, status

from backend.app.modules.approvals.security import (
    require_human_approval_token,
)
from backend.app.modules.approvals.service import (
    ApprovalNotFoundError,
    approval_registry,
)
from backend.app.modules.identity.schemas import AgentCreate
from backend.app.modules.identity.service import agent_registry
from backend.app.modules.identity.token_service import mission_token_service
from backend.app.modules.delegation.service import delegation_service
from backend.app.modules.intent.service import intent_compiler_service
from backend.app.modules.missions.schemas import (
    MissionBootstrapPendingResponse,
    MissionBootstrapRequest,
    MissionBootstrapResponse,
)

router = APIRouter(prefix="/missions", tags=["Mission Management"])


@router.post(
    "/bootstrap",
    response_model=MissionBootstrapResponse | MissionBootstrapPendingResponse,
    status_code=status.HTTP_201_CREATED,
)
def bootstrap_mission(
    data: MissionBootstrapRequest,
    response: Response,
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

    decision = compilation["decision"]
    token_subject_suffix = reviewer_id

    if decision == "REQUIRES_HUMAN_APPROVAL":
        reasons = list(compilation["reasons"])
        approval_id = (data.approval_id or "").strip()

        if not approval_id:
            approval = approval_registry.create(
                mission_id=mission_id,
                user_request=data.user_request,
                reason="; ".join(reasons),
            )
            response.status_code = status.HTTP_202_ACCEPTED
            return MissionBootstrapPendingResponse(
                mission_id=mission_id,
                approval_id=approval.approval_id,
                reasons=reasons,
            )

        try:
            approval = approval_registry.get(approval_id)
        except ApprovalNotFoundError:
            raise HTTPException(
                status_code=404,
                detail="Approval request not found",
            )

        if (
            approval.mission_id != mission_id
            or approval.user_request != data.user_request
        ):
            raise HTTPException(
                status_code=403,
                detail="Approval request does not match this mission request",
            )

        if approval.status == "REJECTED":
            raise HTTPException(
                status_code=403,
                detail="Human reviewer rejected this mission request",
            )

        if approval.status != "APPROVED":
            raise HTTPException(
                status_code=409,
                detail="Human approval is still pending",
            )

        token_subject_suffix = approval.reviewer_id or reviewer_id
        compiled = {
            "scope": sorted(set(data.permissions)),
            "constraints": {
                "resources": list(data.resources),
                "actions": list(data.actions),
                "max_depth": 3,
            },
        }

    elif decision != "COMPILED":
        raise HTTPException(status_code=422, detail="Intent not compiled")

    else:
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
        user_subject=f"user:{token_subject_suffix}",
    )

    return MissionBootstrapResponse(
        mission_id=mission_id,
        agent_id=str(agent.id),
        access_token=token,
    )
