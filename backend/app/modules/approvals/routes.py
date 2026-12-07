from fastapi import APIRouter, Depends, HTTPException

from backend.app.modules.approvals.schemas import (
    ApprovalRecord,
    ApprovalResolutionRequest,
)
from backend.app.modules.approvals.security import (
    require_human_approval_token,
)
from backend.app.modules.approvals.service import (
    ApprovalAlreadyResolvedError,
    ApprovalNotFoundError,
    approval_registry,
)


router = APIRouter(
    prefix="/approvals",
    tags=["Human Approvals"],
)


@router.get("/", response_model=list[ApprovalRecord])
def list_approvals(
    reviewer_id: str = Depends(require_human_approval_token),
):
    return approval_registry.list_all()


@router.get("/{approval_id}", response_model=ApprovalRecord)
def get_approval(
    approval_id: str,
    reviewer_id: str = Depends(require_human_approval_token),
):
    try:
        return approval_registry.get(approval_id)
    except ApprovalNotFoundError:
        raise HTTPException(
            status_code=404,
            detail="Approval request not found",
        )


@router.post("/{approval_id}/approve", response_model=ApprovalRecord)
def approve_request(
    approval_id: str,
    data: ApprovalResolutionRequest,
    reviewer_id: str = Depends(require_human_approval_token),
):
    try:
        return approval_registry.resolve(
            approval_id=approval_id,
            decision="APPROVED",
            reviewer_id=reviewer_id,
            resolution_reason=data.resolution_reason,
        )
    except ApprovalNotFoundError:
        raise HTTPException(
            status_code=404,
            detail="Approval request not found",
        )
    except ApprovalAlreadyResolvedError:
        raise HTTPException(
            status_code=409,
            detail="Approval request has already been resolved",
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.post("/{approval_id}/reject", response_model=ApprovalRecord)
def reject_request(
    approval_id: str,
    data: ApprovalResolutionRequest,
    reviewer_id: str = Depends(require_human_approval_token),
):
    try:
        return approval_registry.resolve(
            approval_id=approval_id,
            decision="REJECTED",
            reviewer_id=reviewer_id,
            resolution_reason=data.resolution_reason,
        )
    except ApprovalNotFoundError:
        raise HTTPException(
            status_code=404,
            detail="Approval request not found",
        )
    except ApprovalAlreadyResolvedError:
        raise HTTPException(
            status_code=409,
            detail="Approval request has already been resolved",
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
