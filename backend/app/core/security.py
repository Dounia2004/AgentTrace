from datetime import datetime, timezone
from uuid import UUID

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.app.modules.identity.service import agent_registry
from backend.app.modules.identity.token_service import mission_token_service
from backend.app.modules.delegation.service import delegation_service
from lab.detection.events import emit_detection_event


bearer_scheme = HTTPBearer()


def validate_mission_token(token: str) -> dict:
    """Valide un JWT, sa mission et toute sa chaîne de délégation."""

    try:
        payload = mission_token_service.verify_token(token)

        actor_chain = []
        actor = payload["act"]

        while actor is not None:
            subject = actor["sub"]

            if not subject.startswith("agent:"):
                raise ValueError("Invalid actor identity")

            actor_chain.append(UUID(subject.removeprefix("agent:")))
            actor = actor.get("act")

        if not actor_chain or len(actor_chain) != len(set(actor_chain)):
            raise ValueError("Invalid actor chain")

    except (ValueError, KeyError, TypeError, AttributeError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired mission token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    for agent_id in actor_chain:
        agent = agent_registry.get_agent(agent_id)
        if agent is None or not agent.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unknown or inactive agent",
            )

    mission_id = payload["mission_id"]

    if not delegation_service.is_mission_active(mission_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Mission is not active",
        )

    root_id = delegation_service.mission_roots.get(mission_id)
    if root_id is None or actor_chain[-1] != root_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid mission actor chain",
        )

    for child_id, parent_id in zip(actor_chain, actor_chain[1:]):
        matching_delegations = [
            delegation
            for delegation in delegation_service.delegations.values()
            if delegation.parent_agent_id == parent_id
            and delegation.child_agent_id == child_id
            and delegation.mission_id == mission_id
        ]

        valid_edge = any(
            delegation_service._is_delegation_valid(delegation)
            for delegation in matching_delegations
        )

        if not valid_edge:
            expired_delegation = next(
                (
                    delegation
                    for delegation in matching_delegations
                    if delegation.is_active
                    and delegation.expires_at is not None
                    and delegation.expires_at <= datetime.now(timezone.utc)
                ),
                None,
            )

            if expired_delegation is not None:
                emit_detection_event(
                    event_type="expired_permission_reuse",
                    event_outcome="blocked",
                    agent_id=str(child_id),
                    mission_id=mission_id,
                    reason_code="EXPIRED_DELEGATION_REUSED",
                    source="token_validation",
                    requested_permissions=sorted(set(payload.get("scope", []))),
                    granted_permissions=sorted(
                        set(expired_delegation.delegated_permissions)
                    ),
                    delegation_id=str(expired_delegation.id),
                )

            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid or revoked delegation chain",
            )

    return payload


def get_current_mission(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
) -> dict:
    """Dépendance FastAPI utilisant la validation commune."""
    return validate_mission_token(credentials.credentials)
