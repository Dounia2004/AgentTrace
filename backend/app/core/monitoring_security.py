"""Dedicated authentication for AgentTrace SOC monitoring."""

import secrets

from fastapi import Header, HTTPException, status

from backend.app.core.config import settings


def require_monitoring_access(
    token: str | None = Header(
        default=None,
        alias="X-AgentTrace-Monitoring-Token",
    ),
) -> bool:
    """Authorize an SOC operator using the dedicated monitoring token."""

    expected_token = settings.AGENTTRACE_MONITORING_TOKEN

    if expected_token is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="SOC monitoring authentication is not configured",
        )

    if token is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing SOC monitoring token",
        )

    if not secrets.compare_digest(token, expected_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid SOC monitoring token",
        )

    return True
