import hmac

from fastapi import HTTPException, Security
from fastapi.security import APIKeyHeader

from backend.app.core.config import settings


human_approval_header = APIKeyHeader(
    name="X-Human-Approval-Token",
    auto_error=False,
)


def require_human_approval_token(
    token: str | None = Security(human_approval_header),
) -> str:
    if not token or not hmac.compare_digest(
        token,
        settings.HUMAN_APPROVAL_TOKEN,
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing human approval credentials",
        )

    return "configured-human-reviewer"
