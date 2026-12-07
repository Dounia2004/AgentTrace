from fastapi import APIRouter, Depends

from backend.app.core.security import get_current_mission
from backend.app.modules.approvals.service import approval_registry
from backend.app.modules.intent.schemas import (
    IntentCompileRequest,
    IntentCompileResponse,
)
from backend.app.modules.intent.service import intent_compiler_service


router = APIRouter(prefix="/intents", tags=["Intent Compiler"])


@router.post("/compile", response_model=IntentCompileResponse)
def compile_intent(
    data: IntentCompileRequest,
    mission: dict = Depends(get_current_mission),
):
    result = intent_compiler_service.compile(
        user_request=data.user_request,
        mode=data.mode,
        mission=mission,
    )

    if result["decision"] == "REQUIRES_HUMAN_APPROVAL":
        approval = approval_registry.create(
            mission_id=mission["mission_id"],
            user_request=data.user_request,
            reason="; ".join(result["reasons"]),
        )

        result["approval_id"] = approval.approval_id

    return result
