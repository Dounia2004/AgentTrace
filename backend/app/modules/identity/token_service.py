
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import jwt
from jwt.exceptions import InvalidTokenError

from backend.app.core.config import settings


class MissionTokenService:
    """Émission et vérification des jetons de mission AgentTrace."""

    ISSUER = "agenttrace-idp"

    def create_token(
        self,
        agent_id: UUID,
        mission_id: str,
        permissions: list[str],
        user_subject: str = "user:local-dev",
        actor_chain: list[UUID] | None = None,
        constraints: dict | None = None,
    ) -> str:
        if not mission_id.strip():
            raise ValueError("Mission ID cannot be empty")

        if not permissions or not all(
            isinstance(permission, str) and permission.strip()
            for permission in permissions
        ):
            raise ValueError("At least one valid permission is required")

        if not isinstance(user_subject, str) or not user_subject.strip():
            raise ValueError("User subject cannot be empty")

        # L'agent courant doit être le premier acteur de la chaîne.
        chain = [agent_id] if actor_chain is None else actor_chain

        if not isinstance(chain, list) or not chain:
            raise ValueError("Actor chain cannot be empty")

        if not all(isinstance(item, UUID) for item in chain):
            raise ValueError("Actor chain must contain UUID values")

        if chain[0] != agent_id:
            raise ValueError("Actor chain must start with the current agent")

        if len(chain) != len(set(chain)):
            raise ValueError("Actor chain cannot contain duplicate agents")

        # Construction du claim act imbriqué.
        act = None
        for current_agent_id in reversed(chain):
            node = {"sub": f"agent:{current_agent_id}"}
            if act is not None:
                node["act"] = act
            act = node

        token_constraints = (
            {"resources": [], "actions": [], "max_depth": 3}
            if constraints is None
            else constraints
        )

        if (
            not isinstance(token_constraints, dict)
            or not isinstance(token_constraints.get("resources"), list)
            or not all(
                isinstance(item, str) and item.strip()
                for item in token_constraints.get("resources", [])
            )
            or not isinstance(token_constraints.get("actions"), list)
            or not all(
                isinstance(item, str) and item.strip()
                for item in token_constraints.get("actions", [])
            )
            or not isinstance(token_constraints.get("max_depth"), int)
            or isinstance(token_constraints.get("max_depth"), bool)
            or token_constraints["max_depth"] < 0
        ):
            raise ValueError("Invalid token constraints")

        now = datetime.now(timezone.utc)
        expiration = now + timedelta(
            minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES
        )

        payload = {
            "iss": self.ISSUER,
            "sub": user_subject,
            "act": act,
            "mission_id": mission_id,
            "scope": sorted(set(permissions)),
            "constraints": token_constraints,
            "iat": now,
            "exp": expiration,
            "jti": str(uuid4()),
        }

        return jwt.encode(
            payload,
            settings.JWT_SECRET_KEY,
            algorithm=settings.JWT_ALGORITHM,
        )

    def verify_token(self, token: str) -> dict:
        try:
            payload = jwt.decode(
                token,
                settings.JWT_SECRET_KEY,
                algorithms=[settings.JWT_ALGORITHM],
                issuer=self.ISSUER,
                options={
                    "require": [
                        "iss",
                        "sub",
                        "act",
                        "mission_id",
                        "scope",
                        "constraints",
                        "iat",
                        "exp",
                        "jti",
                    ]
                },
            )
        except InvalidTokenError as exc:
            raise ValueError("Invalid or expired mission token") from exc

        iat = payload["iat"]
        exp = payload["exp"]

        if (
            isinstance(iat, bool)
            or not isinstance(iat, (int, float))
            or isinstance(exp, bool)
            or not isinstance(exp, (int, float))
            or exp <= iat
        ):
            raise ValueError("Invalid token date claims")

        if not isinstance(payload["sub"], str) or not payload["sub"].strip():
            raise ValueError("Invalid user identity claim")

        if (
            not isinstance(payload["mission_id"], str)
            or not payload["mission_id"].strip()
        ):
            raise ValueError("Invalid mission ID claim")

        scope = payload["scope"]
        if not isinstance(scope, list) or not scope or not all(
            isinstance(permission, str) and permission.strip()
            for permission in scope
        ):
            raise ValueError("Invalid scope claim")

        constraints = payload["constraints"]
        if (
            not isinstance(constraints, dict)
            or not isinstance(constraints.get("resources"), list)
            or not all(
                isinstance(item, str) and item.strip()
                for item in constraints.get("resources", [])
            )
            or not isinstance(constraints.get("actions"), list)
            or not all(
                isinstance(item, str) and item.strip()
                for item in constraints.get("actions", [])
            )
            or not isinstance(constraints.get("max_depth"), int)
            or isinstance(constraints.get("max_depth"), bool)
            or constraints["max_depth"] < 0
        ):
            raise ValueError("Invalid constraints claim")

        # Vérifier la structure imbriquée des acteurs.
        actor = payload["act"]
        if not isinstance(actor, dict):
            raise ValueError("Invalid actor claim")

        seen_agents = set()
        while actor is not None:
            if not isinstance(actor, dict):
                raise ValueError("Invalid actor chain")

            subject = actor.get("sub")
            if not isinstance(subject, str) or not subject.startswith("agent:"):
                raise ValueError("Invalid actor identity claim")

            try:
                agent_id = UUID(subject.removeprefix("agent:"))
            except ValueError as exc:
                raise ValueError("Invalid actor identity claim") from exc

            if agent_id in seen_agents:
                raise ValueError("Actor chain cannot contain cycles")

            seen_agents.add(agent_id)
            actor = actor.get("act")

        try:
            UUID(payload["jti"])
        except (ValueError, TypeError):
            raise ValueError("Invalid JWT ID claim")

        return payload


mission_token_service = MissionTokenService()
