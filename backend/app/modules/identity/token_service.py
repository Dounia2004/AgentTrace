from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import jwt
from jwt.exceptions import InvalidTokenError

from backend.app.core.config import settings


class MissionTokenService:
    """Émission et vérification des jetons de mission AgentTrace."""

    ISSUER = "agenttrace"

    def create_token(
        self,
        agent_id: UUID,
        mission_id: str,
        permissions: list[str],
    ) -> str:
        if not mission_id.strip():
            raise ValueError("Mission ID cannot be empty")

        if not permissions:
            raise ValueError("At least one permission is required")

        now = datetime.now(timezone.utc)
        expiration = now + timedelta(
            minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES
        )

        payload = {
            "sub": str(agent_id),
            "mission_id": mission_id,
            "permissions": sorted(set(permissions)),
            "iss": self.ISSUER,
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
                        "sub",
                        "mission_id",
                        "permissions",
                        "iat",
                        "exp",
                        "jti",
                        "iss",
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
        ):
            raise ValueError("Invalid token date claims")

        if exp <= iat:
            raise ValueError("Invalid token date claims")

        if not isinstance(payload["permissions"], list) or not payload["permissions"]:
            raise ValueError("Invalid permissions claim")

        if not all(
            isinstance(permission, str) and permission.strip()
            for permission in payload["permissions"]
        ):
            raise ValueError("Invalid permissions claim")

        if not isinstance(payload["mission_id"], str) or not payload["mission_id"].strip():
            raise ValueError("Invalid mission ID claim")

        try:
            UUID(payload["sub"])
        except (ValueError, TypeError):
            raise ValueError("Invalid agent identity claim")

        try:
            UUID(payload["jti"])
        except (ValueError, TypeError):
            raise ValueError("Invalid JWT ID claim")

        return payload


mission_token_service = MissionTokenService()
