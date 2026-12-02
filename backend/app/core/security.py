from uuid import UUID

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.app.modules.identity.service import agent_registry
from backend.app.modules.identity.token_service import mission_token_service


bearer_scheme = HTTPBearer()


def get_current_mission(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
) -> dict:
    """Vérifie le JWT et retourne l'identité et la mission de l'agent."""

    try:
        payload = mission_token_service.verify_token(credentials.credentials)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired mission token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    agent_id = UUID(payload["sub"])
    agent = agent_registry.get_agent(agent_id)

    if agent is None or not agent.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unknown or inactive agent",
        )

    return payload
