from uuid import UUID

from fastapi import HTTPException, status

from backend.app.modules.identity.service import agent_registry
from backend.app.modules.identity.token_service import mission_token_service
from backend.app.modules.delegation.service import delegation_service


class TokenExchangeService:

    def exchange_token(
        self,
        parent_payload: dict,
        child_agent_id: UUID,
        requested_scope: list[str],
        requested_constraints: dict | None = None,
    ) -> str:

        mission_id = parent_payload["mission_id"]
        parent_scope = set(parent_payload["scope"])

        # Vérifier la chaîne actuelle du parent.
        actor_chain = []
        actor = parent_payload["act"]

        while actor is not None:
            actor_chain.append(
                UUID(actor["sub"].removeprefix("agent:"))
            )
            actor = actor.get("act")

        parent_agent_id = actor_chain[0]

        # Vérifier que l'agent enfant existe et est actif.
        child = agent_registry.get_agent(child_agent_id)

        if child is None or not child.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unknown or inactive child agent",
            )

        # Vérifier la chaîne de délégation réelle.
        root_id = delegation_service.mission_roots.get(mission_id)

        if not actor_chain or actor_chain[-1] != root_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid mission actor chain",
            )

        for parent_id, current_id in zip(actor_chain[1:], actor_chain):
            valid_edge = any(
                delegation.parent_agent_id == parent_id
                and delegation.child_agent_id == current_id
                and delegation.mission_id == mission_id
                and delegation_service._is_delegation_valid(delegation)
                for delegation in delegation_service.delegations.values()
            )

            if not valid_edge:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Invalid delegation chain",
                )

        # Vérifier la délégation directe parent -> enfant.
        delegation = next(
            (
                item
                for item in delegation_service.delegations.values()
                if item.parent_agent_id == parent_agent_id
                and item.child_agent_id == child_agent_id
                and item.mission_id == mission_id
                and delegation_service._is_delegation_valid(item)
            ),
            None,
        )

        if delegation is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="No active delegation found",
            )

        # Les permissions doivent être réduites.
        allowed_scope = (
            parent_scope
            & set(delegation.delegated_permissions)
            & set(child.allowed_tools)
        )

        if not requested_scope or not set(requested_scope).issubset(allowed_scope):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Requested scope exceeds delegated permissions",
            )

        # Vérifier la profondeur maximale.
        parent_constraints = parent_payload["constraints"]
        remaining_depth = parent_constraints["max_depth"] - 1

        if remaining_depth < 0 or len(actor_chain) > parent_constraints["max_depth"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Maximum delegation depth exceeded",
            )

        constraints = requested_constraints or {
            "resources": parent_constraints["resources"],
            "actions": parent_constraints["actions"],
            "max_depth": remaining_depth,
        }

        # Les contraintes enfant ne doivent pas élargir celles du parent.
        for key in ("resources", "actions"):
            parent_values = parent_constraints[key]
            child_values = constraints.get(key)

            if not isinstance(child_values, list):
                raise HTTPException(status_code=400, detail="Invalid constraints")

            if parent_values and not set(child_values).issubset(set(parent_values)):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Child {key} exceed parent constraints",
                )

        if (
            not isinstance(constraints.get("max_depth"), int)
            or isinstance(constraints.get("max_depth"), bool)
            or constraints["max_depth"] < 0
            or constraints["max_depth"] > remaining_depth
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid delegation depth constraint",
            )

        # Émettre le token du sous-agent.
        return mission_token_service.create_token(
            agent_id=child_agent_id,
            mission_id=mission_id,
            permissions=requested_scope,
            user_subject=parent_payload["sub"],
            actor_chain=[child_agent_id, *actor_chain],
            constraints=constraints,
        )


token_exchange_service = TokenExchangeService()
