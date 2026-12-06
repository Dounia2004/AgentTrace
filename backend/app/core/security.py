from uuid import UUID

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.app.modules.identity.service import agent_registry
from backend.app.modules.identity.token_service import mission_token_service
from backend.app.modules.delegation.service import delegation_service


bearer_scheme = HTTPBearer()


def get_current_mission(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
) -> dict:
    """Vérifie le JWT et toute sa chaîne de délégation."""

    try:
        payload = mission_token_service.verify_token(credentials.credentials)

        actor_chain = []
        actor = payload["act"]

        while actor is not None:
            subject = actor["sub"]

            if not subject.startswith("agent:"):
                raise ValueError("Invalid actor identity")

            actor_chain.append(
                UUID(subject.removeprefix("agent:"))
            )
            actor = actor.get("act")

        if not actor_chain or len(actor_chain) != len(set(actor_chain)):
            raise ValueError("Invalid actor chain")

    except (ValueError, KeyError, TypeError, AttributeError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired mission token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Tous les agents de la chaîne doivent être actifs.
    for agent_id in actor_chain:
        agent = agent_registry.get_agent(agent_id)

        if agent is None or not agent.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unknown or inactive agent",
            )

    mission_id = payload["mission_id"]

    # Le dernier agent de la chaîne doit être la racine enregistrée.
    root_id = delegation_service.mission_roots.get(mission_id)

    if root_id is None or actor_chain[-1] != root_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid mission actor chain",
        )

    # Vérifier chaque délégation parent -> enfant.
    for child_id, parent_id in zip(actor_chain, actor_chain[1:]):
        valid_edge = any(
            delegation.parent_agent_id == parent_id
            and delegation.child_agent_id == child_id
            and delegation.mission_id == mission_id
            and delegation_service._is_delegation_valid(delegation)
            for delegation in delegation_service.delegations.values()
        )

        if not valid_edge:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid or revoked delegation chain",
            )

    return payload
