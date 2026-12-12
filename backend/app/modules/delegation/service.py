
from datetime import datetime, timezone
from uuid import UUID

from fastapi import HTTPException, status
import networkx as nx

from backend.app.modules.delegation.schemas import (
    DelegationCreate,
    DelegationResponse,
)
from backend.app.modules.identity.service import agent_registry
from lab.detection.events import emit_detection_event


class DelegationService:

    def __init__(self):
        self.delegations: dict[UUID, DelegationResponse] = {}
        self.mission_roots: dict[str, UUID] = {}
        self.mission_states: dict[str, str] = {}

    def _is_delegation_valid(self, delegation: DelegationResponse) -> bool:
        """Vérifie qu'une délégation est active et non expirée."""

        if not delegation.is_active:
            return False

        if delegation.expires_at is None:
            return True

        return delegation.expires_at > datetime.now(timezone.utc)

    def register_mission_root(self, mission_id: str, agent_id: UUID) -> None:
        """Enregistre explicitement l'agent racine d'une mission."""

        if not mission_id or not mission_id.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Mission ID cannot be empty",
            )

        agent = agent_registry.get_agent(agent_id)

        if agent is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Agent not found",
            )

        if not agent.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Inactive agents cannot be mission roots",
            )

        existing_root = self.mission_roots.get(mission_id)

        if existing_root is not None and existing_root != agent_id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A root agent is already registered for this mission",
            )

        # Réenregistrer le même agent est autorisé, mais ne
        # réactive jamais une mission déjà clôturée.
        self.mission_roots[mission_id] = agent_id
        self.mission_states.setdefault(mission_id, "ACTIVE")

    def is_mission_active(self, mission_id: str) -> bool:
        """Retourne True uniquement pour une mission explicitement active."""
        return (
            mission_id in self.mission_roots
            and self.mission_states.get(mission_id) == "ACTIVE"
        )

    def end_mission(self, mission_id: str, actor_id: UUID) -> None:
        """Clôture une mission ; seul son agent racine peut le faire."""
        root_id = self.mission_roots.get(mission_id)

        if root_id is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Mission not found",
            )

        if actor_id != root_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only the mission root can end the mission",
            )

        if not self.is_mission_active(mission_id):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Mission is already inactive",
            )

        self.mission_states[mission_id] = "ENDED"

    def _path_exists(self, start_id: UUID, target_id: UUID, mission_id: str) -> bool:
        """
        Vérifie s'il existe déjà un chemin entre deux agents
        dans les délégations actives.
        """
        adjacency: dict[UUID, list[UUID]] = {}

        # Construire le graphe des délégations actives.
        for delegation in self.delegations.values():
            if self._is_delegation_valid(delegation) and delegation.mission_id == mission_id:
                adjacency.setdefault(
                    delegation.parent_agent_id, []
                ).append(delegation.child_agent_id)

        # Parcours du graphe avec une pile.
        stack = [start_id]
        visited = set()

        while stack:
            current = stack.pop()

            if current == target_id:
                return True

            if current in visited:
                continue

            visited.add(current)
            stack.extend(adjacency.get(current, []))

        return False

    def get_effective_permissions(
        self,
        agent_id: UUID,
        mission_id: str,
    ) -> set[str]:
        """
        Calcule les permissions réellement disponibles pour un agent.

        Un agent doit appartenir à une chaîne de délégation active
        depuis la racine de sa mission.
        """

        if not self.is_mission_active(mission_id):
            return set()

        agent = agent_registry.get_agent(agent_id)

        if agent is None or not agent.is_active:
            return set()

        # L'agent racine possède les capacités initiales de la mission.
        if self.mission_roots.get(mission_id) == agent_id:
            return set(agent.allowed_tools)

        # Sans chaîne active depuis la racine, aucune permission.
        if not self.verify_delegation_chain(agent_id, mission_id):
            return set()

        incoming_delegations = [
            delegation
            for delegation in self.delegations.values()
            if delegation.child_agent_id == agent_id
            and delegation.mission_id == mission_id
            and self._is_delegation_valid(delegation)
        ]

        granted_permissions = set()

        for delegation in incoming_delegations:
            # Le parent ne peut transmettre que ses permissions effectives.
            parent_permissions = self.get_effective_permissions(
                delegation.parent_agent_id,
                mission_id,
            )

            granted_permissions.update(
                set(delegation.delegated_permissions)
                .intersection(parent_permissions)
            )

        # Ne jamais dépasser les capacités initiales de l'agent.
        return granted_permissions.intersection(set(agent.allowed_tools))


    def get_delegation_graph(self, mission_id: str) -> nx.DiGraph:
        """
        Construit le graphe orienté des délégations actives d'une mission.

        Chaque nœud représente un agent.
        Chaque arête représente une délégation parent -> enfant.
        """

        graph = nx.DiGraph()

        # Ajouter la racine de la mission, même sans délégation.
        root_id = self.mission_roots.get(mission_id)

        if root_id is not None:
            root_agent = agent_registry.get_agent(root_id)
            graph.add_node(
                root_id,
                name=root_agent.name if root_agent else None,
                owner=root_agent.owner if root_agent else None,
                is_root=True,
            )

        # Ajouter uniquement les délégations actives de cette mission.
        for delegation in self.delegations.values():
            if (
                delegation.mission_id != mission_id
                or not self._is_delegation_valid(delegation)
            ):
                continue

            parent = agent_registry.get_agent(delegation.parent_agent_id)
            child = agent_registry.get_agent(delegation.child_agent_id)

            graph.add_node(
                delegation.parent_agent_id,
                name=parent.name if parent else None,
                owner=parent.owner if parent else None,
                is_root=(delegation.parent_agent_id == root_id),
            )

            graph.add_node(
                delegation.child_agent_id,
                name=child.name if child else None,
                owner=child.owner if child else None,
                is_root=(delegation.child_agent_id == root_id),
            )

            graph.add_edge(
                delegation.parent_agent_id,
                delegation.child_agent_id,
                delegation_id=str(delegation.id),
                mission_id=delegation.mission_id,
                delegated_permissions=list(delegation.delegated_permissions),
                is_active=delegation.is_active,
            )

        return graph

    def verify_delegation_chain(
        self,
        agent_id: UUID,
        mission_id: str,
    ) -> bool:
        """
        Vérifie que l'agent appartient à la chaîne de délégation
        depuis la racine de la mission.

        Retourne False si la mission n'a pas de racine,
        si l'agent est absent du graphe ou si aucun chemin n'existe.
        """

        root_id = self.mission_roots.get(mission_id)

        if root_id is None:
            return False

        graph = self.get_delegation_graph(mission_id)

        if agent_id not in graph:
            return False

        return nx.has_path(graph, root_id, agent_id)

    def create_delegation(
        self,
        data: DelegationCreate
    ) -> DelegationResponse:

        if data.mission_id not in self.mission_roots:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Mission root is not registered",
            )

        if not self.is_mission_active(data.mission_id):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot create a delegation for an inactive mission",
            )

        parent = agent_registry.get_agent(data.parent_agent_id)
        child = agent_registry.get_agent(data.child_agent_id)

        # 1. Vérifier l'existence des agents.
        if parent is None or child is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Parent or child agent not found",
            )

        # 2. Vérifier que les agents sont actifs.
        if not parent.is_active or not child.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Inactive agents cannot participate in delegation",
            )

        # 3. Empêcher l'auto-délégation.
        if parent.id == child.id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="An agent cannot delegate to itself",
            )

        # 4. Empêcher la création d'un cycle de délégation.
        if self._path_exists(child.id, parent.id, data.mission_id):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Delegation would create a cycle",
            )

        # Vérifier que la mission possède une racine enregistrée.
        if data.mission_id not in self.mission_roots:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Mission root is not registered",
            )

        # 4. Vérifier les permissions effectives du parent.
        parent_permissions = self.get_effective_permissions(
            parent.id,
            data.mission_id,
        )
        requested_permissions = set(data.delegated_permissions)

        unauthorized = requested_permissions - parent_permissions

        if unauthorized:
            event_type = (
                "delegation_escalation"
                if parent.id != self.mission_roots[data.mission_id]
                else "excessive_permissions"
            )

            emit_detection_event(
                event_type=event_type,
                event_outcome="blocked",
                agent_id=str(parent.id),
                mission_id=data.mission_id,
                reason_code="PERMISSION_SCOPE_EXCEEDED",
                source="delegation_service",
                requested_permissions=sorted(requested_permissions),
                granted_permissions=sorted(parent_permissions),
            )

            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission escalation detected: {sorted(unauthorized)}",
            )
        # 5. Vérifier les capacités de l'enfant.
        if not requested_permissions.issubset(set(child.allowed_tools)):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Delegated permissions exceed child agent capabilities",
            )

        # 6. Enregistrer la délégation.
        delegation = DelegationResponse(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id=data.mission_id,
            delegated_permissions=sorted(requested_permissions),
            expires_at=data.expires_at,
        )

        self.delegations[delegation.id] = delegation

        return delegation


    def revoke_delegation(
        self,
        delegation_id: UUID,
        actor_id: UUID,
    ) -> DelegationResponse:
        """Révoque une délégation si l'acteur est autorisé."""

        delegation = self.delegations.get(delegation_id)

        if delegation is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Delegation not found",
            )

        if not delegation.is_active:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Delegation is already revoked",
            )

        # Vérifier que l'acteur existe et qu'il est actif.
        actor = agent_registry.get_agent(actor_id)

        if actor is None or not actor.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Inactive or unknown actor cannot revoke delegations",
            )

        # Seul le parent ou la racine de la mission peut révoquer.
        root_id = self.mission_roots.get(delegation.mission_id)

        if actor_id != delegation.parent_agent_id and actor_id != root_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Actor is not authorized to revoke this delegation",
            )

        delegation.is_active = False
        delegation.revoked_at = datetime.now(timezone.utc)
        delegation.revoked_by = actor_id

        return delegation


delegation_service = DelegationService()
