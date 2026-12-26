from datetime import datetime, timedelta, timezone

import networkx as nx
import pytest
from fastapi import HTTPException

from backend.app.modules.identity.schemas import AgentCreate
from backend.app.modules.identity.service import AgentRegistry
from backend.app.modules.identity.token_service import mission_token_service
from backend.app.modules.delegation.schemas import DelegationCreate
from backend.app.modules.delegation.service import DelegationService


def _auth_headers(agent_id):

    token = mission_token_service.create_token(
        agent_id=agent_id,
        mission_id="mission-test-001",
        permissions=["s3.read"],
    )
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def setup_delegation(monkeypatch):
    registry = AgentRegistry()

    parent = registry.create_agent(
        AgentCreate(
            name="Parent Agent",
            owner="Security Team",
            allowed_tools=["s3.read", "s3.list"],
        )
    )

    child = registry.create_agent(
        AgentCreate(
            name="Child Agent",
            owner="Security Team",
            allowed_tools=["s3.read", "s3.list"],
        )
    )

    monkeypatch.setattr(
        "backend.app.modules.delegation.service.agent_registry",
        registry,
    )

    monkeypatch.setattr(
        "backend.app.core.security.agent_registry",
        registry,
    )

    service = DelegationService()
    monkeypatch.setattr(
        "backend.app.core.security.delegation_service",
        service,
    )
    service.register_mission_root(
        mission_id="mission-test-001",
        agent_id=parent.id,
    )

    return registry, service, parent, child


def test_create_valid_delegation(setup_delegation):
    registry, service, parent, child = setup_delegation

    data = DelegationCreate(
        parent_agent_id=parent.id,
        child_agent_id=child.id,
        mission_id="mission-test-001",
        delegated_permissions=["s3.read"],
    )

    result = service.create_delegation(data)

    assert result.parent_agent_id == parent.id
    assert result.child_agent_id == child.id
    assert result.delegated_permissions == ["s3.read"]
    assert result.is_active is True


def test_reject_unknown_parent(setup_delegation):
    registry, service, parent, child = setup_delegation

    data = DelegationCreate(
        parent_agent_id=__import__("uuid").uuid4(),
        child_agent_id=child.id,
        mission_id="mission-test-001",
        delegated_permissions=["s3.read"],
    )

    with pytest.raises(HTTPException) as exc:
        service.create_delegation(data)

    assert exc.value.status_code == 404


def test_reject_unknown_child(setup_delegation):
    registry, service, parent, child = setup_delegation

    data = DelegationCreate(
        parent_agent_id=parent.id,
        child_agent_id=__import__("uuid").uuid4(),
        mission_id="mission-test-001",
        delegated_permissions=["s3.read"],
    )

    with pytest.raises(HTTPException) as exc:
        service.create_delegation(data)

    assert exc.value.status_code == 404


def test_reject_self_delegation(setup_delegation):
    registry, service, parent, child = setup_delegation

    data = DelegationCreate(
        parent_agent_id=parent.id,
        child_agent_id=parent.id,
        mission_id="mission-test-001",
        delegated_permissions=["s3.read"],
    )

    with pytest.raises(HTTPException) as exc:
        service.create_delegation(data)

    assert exc.value.status_code == 400


def test_reject_permission_escalation(setup_delegation):
    registry, service, parent, child = setup_delegation

    data = DelegationCreate(
        parent_agent_id=parent.id,
        child_agent_id=child.id,
        mission_id="mission-test-001",
        delegated_permissions=["s3.delete"],
    )

    with pytest.raises(HTTPException) as exc:
        service.create_delegation(data)

    assert exc.value.status_code == 403


def test_reject_inactive_parent(setup_delegation):
    registry, service, parent, child = setup_delegation
    registry.agents[parent.id] = parent.model_copy(
        update={"is_active": False}
    )

    data = DelegationCreate(
        parent_agent_id=parent.id,
        child_agent_id=child.id,
        mission_id="mission-test-001",
        delegated_permissions=["s3.read"],
    )

    with pytest.raises(HTTPException) as exc:
        service.create_delegation(data)

    assert exc.value.status_code == 403


def test_reject_permissions_outside_child_capabilities(setup_delegation):
    registry, service, parent, child = setup_delegation

    data = DelegationCreate(
        parent_agent_id=parent.id,
        child_agent_id=child.id,
        mission_id="mission-test-001",
        delegated_permissions=["s3.list"],
    )

    restricted_child = child.model_copy(
        update={"allowed_tools": ["s3.read"]}
    )
    registry.agents[child.id] = restricted_child

    with pytest.raises(HTTPException) as exc:
        service.create_delegation(data)

    assert exc.value.status_code == 403
def test_reject_delegation_beyond_received_permissions(setup_delegation):
    registry, service, parent, child = setup_delegation

    grandchild = registry.create_agent(
        AgentCreate(
            name="Grandchild Agent",
            owner="Security Team",
            allowed_tools=["s3.read", "s3.list"],
        )
    )

    # Le parent délègue uniquement s3.read à l'enfant.
    first_delegation = DelegationCreate(
        parent_agent_id=parent.id,
        child_agent_id=child.id,
        mission_id="mission-test-001",
        delegated_permissions=["s3.read"],
    )

    service.create_delegation(first_delegation)

    # L'enfant essaie de transmettre s3.list au petit-enfant.
    second_delegation = DelegationCreate(
        parent_agent_id=child.id,
        child_agent_id=grandchild.id,
        mission_id="mission-test-001",
        delegated_permissions=["s3.list"],
    )

    with pytest.raises(HTTPException) as exc:
        service.create_delegation(second_delegation)

    assert exc.value.status_code == 403

def test_reject_delegation_cycle(setup_delegation):
    registry, service, parent, child = setup_delegation

    grandchild = registry.create_agent(
        AgentCreate(
            name="Grandchild Agent",
            owner="Security Team",
            allowed_tools=["s3.read", "s3.list"],
        )
    )

    # A délègue à B.
    service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    # B délègue à C.
    service.create_delegation(
        DelegationCreate(
            parent_agent_id=child.id,
            child_agent_id=grandchild.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    # C essaie de déléguer à A : cela créerait A -> B -> C -> A.
    with pytest.raises(HTTPException) as exc:
        service.create_delegation(
            DelegationCreate(
                parent_agent_id=grandchild.id,
                child_agent_id=parent.id,
                mission_id="mission-test-001",
                delegated_permissions=["s3.read"],
            )
        )

    assert exc.value.status_code == 409


def test_cycle_detection_is_scoped_to_mission(setup_delegation):
    registry, service, parent, child = setup_delegation

    service.register_mission_root("mission-A", parent.id)
    service.register_mission_root("mission-B", child.id)

    # Mission A : Parent délègue à Child.
    service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-A",
            delegated_permissions=["s3.read"],
        )
    )

    # Mission B : Child délègue au Parent.
    # Cette délégation ne doit pas être considérée comme un cycle.
    result = service.create_delegation(
        DelegationCreate(
            parent_agent_id=child.id,
            child_agent_id=parent.id,
            mission_id="mission-B",
            delegated_permissions=["s3.read"],
        )
    )

    assert result.mission_id == "mission-B"


def test_register_mission_root(setup_delegation):
    registry, service, parent, child = setup_delegation

    service.register_mission_root(
        mission_id="mission-test-001",
        agent_id=parent.id,
    )

    assert service.get_effective_permissions(
        parent.id,
        "mission-test-001",
    ) == {"s3.read", "s3.list"}


def test_permissions_are_attenuated_at_each_delegation_hop(setup_delegation):
    registry, service, parent, child = setup_delegation

    grandchild = registry.create_agent(
        AgentCreate(
            name="Grandchild Agent",
            owner="Security Team",
            allowed_tools=["s3.read", "s3.list"],
        )
    )

    # Le parent délègue deux permissions à l'enfant.
    service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read", "s3.list"],
        )
    )

    # L'enfant ne transmet qu'une seule permission au petit-enfant.
    service.create_delegation(
        DelegationCreate(
            parent_agent_id=child.id,
            child_agent_id=grandchild.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    assert service.get_effective_permissions(
        child.id,
        "mission-test-001",
    ) == {"s3.read", "s3.list"}

    assert service.get_effective_permissions(
        grandchild.id,
        "mission-test-001",
    ) == {"s3.read"}


def test_delegation_graph_tracks_mission_chain(setup_delegation):
    registry, service, parent, child = setup_delegation

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    graph = service.get_delegation_graph("mission-test-001")

    assert graph.is_directed()
    assert graph.has_edge(parent.id, child.id)

    edge_data = graph.get_edge_data(parent.id, child.id)

    assert edge_data["mission_id"] == "mission-test-001"
    assert edge_data["delegated_permissions"] == ["s3.read"]

    other_graph = service.get_delegation_graph("mission-B")

    assert not other_graph.has_edge(parent.id, child.id)


def test_delegation_graph_tracks_full_chain(setup_delegation):
    registry, service, parent, child = setup_delegation

    grandchild = registry.create_agent(
        AgentCreate(
            name="Grandchild Agent",
            owner="Security Team",
            allowed_tools=["s3.read", "s3.list"],
        )
    )

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read", "s3.list"],
        )
    )

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=child.id,
            child_agent_id=grandchild.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    graph = service.get_delegation_graph("mission-test-001")

    assert graph.number_of_nodes() == 3
    assert graph.number_of_edges() == 2

    assert graph.has_edge(parent.id, child.id)
    assert graph.has_edge(child.id, grandchild.id)

    assert graph.get_edge_data(
        parent.id, child.id
    )["delegated_permissions"] == ["s3.list", "s3.read"]

    assert graph.get_edge_data(
        child.id, grandchild.id
    )["delegated_permissions"] == ["s3.read"]


def test_delegation_chain_reaches_agent_from_mission_root(setup_delegation):
    registry, service, parent, child = setup_delegation

    grandchild = registry.create_agent(
        AgentCreate(
            name="Grandchild Agent",
            owner="Security Team",
            allowed_tools=["s3.read"],
        )
    )

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=child.id,
            child_agent_id=grandchild.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    graph = service.get_delegation_graph("mission-test-001")
    root_id = service.mission_roots["mission-test-001"]

    assert nx.has_path(graph, root_id, child.id)
    assert nx.has_path(graph, root_id, grandchild.id)


def test_verify_delegation_chain_accepts_mission_root(setup_delegation):
    registry, service, parent, child = setup_delegation

    root_id = service.mission_roots["mission-test-001"]

    assert service.verify_delegation_chain(
        root_id,
        "mission-test-001",
    ) is True


def test_verify_delegation_chain_accepts_child(setup_delegation):
    registry, service, parent, child = setup_delegation

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    assert service.verify_delegation_chain(
        child.id,
        "mission-test-001",
    ) is True


def test_verify_delegation_chain_rejects_unconnected_agent(setup_delegation):
    registry, service, parent, child = setup_delegation

    isolated_agent = registry.create_agent(
        AgentCreate(
            name="Isolated Agent",
            owner="Security Team",
            allowed_tools=["s3.read"],
        )
    )

    assert service.verify_delegation_chain(
        isolated_agent.id,
        "mission-test-001",
    ) is False


def test_verify_delegation_chain_rejects_mission_without_root(setup_delegation):
    registry, service, parent, child = setup_delegation

    assert service.verify_delegation_chain(
        child.id,
        "mission-without-root",
    ) is False


def test_verify_delegation_chain_rejects_inactive_delegation(setup_delegation):
    registry, service, parent, child = setup_delegation

    delegation = service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    assert service.verify_delegation_chain(
        child.id,
        "mission-test-001",
    ) is True

    # Simuler la révocation de la délégation.
    service.delegations[delegation.id].is_active = False

    assert service.verify_delegation_chain(
        child.id,
        "mission-test-001",
    ) is False


def test_child_cannot_delegate_permission_not_received(setup_delegation):
    registry, service, parent, child = setup_delegation

    grandchild = registry.create_agent(
        AgentCreate(
            name="Grandchild Agent",
            owner="Security Team",
            allowed_tools=["s3.read", "s3.list"],
        )
    )

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    with pytest.raises(HTTPException) as exc:
        service.create_delegation(
            DelegationCreate(
                parent_agent_id=child.id,
                child_agent_id=grandchild.id,
                mission_id="mission-test-001",
                delegated_permissions=["s3.list"],
            )
        )

    assert exc.value.status_code == 403


def test_revoking_parent_delegation_removes_descendant_permissions(
    setup_delegation,
):
    registry, service, parent, child = setup_delegation

    grandchild = registry.create_agent(
        AgentCreate(
            name="Grandchild Agent",
            owner="Security Team",
            allowed_tools=["s3.read"],
        )
    )

    parent_delegation = service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=child.id,
            child_agent_id=grandchild.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    assert service.get_effective_permissions(
        grandchild.id,
        "mission-test-001",
    ) == {"s3.read"}

    # Révoquer la délégation entre la racine et l'agent intermédiaire.
    service.delegations[parent_delegation.id].is_active = False

    assert service.verify_delegation_chain(
        grandchild.id,
        "mission-test-001",
    ) is False

    assert service.get_effective_permissions(
        grandchild.id,
        "mission-test-001",
    ) == set()


def test_deactivating_intermediate_agent_removes_descendant_permissions(
    setup_delegation,
):
    registry, service, parent, child = setup_delegation

    grandchild = registry.create_agent(
        AgentCreate(
            name="Grandchild Agent",
            owner="Security Team",
            allowed_tools=["s3.read"],
        )
    )

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=child.id,
            child_agent_id=grandchild.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    assert service.get_effective_permissions(
        grandchild.id,
        "mission-test-001",
    ) == {"s3.read"}

    # Désactiver l'agent intermédiaire.
    child.is_active = False

    assert service.get_effective_permissions(
        child.id,
        "mission-test-001",
    ) == set()

    assert service.get_effective_permissions(
        grandchild.id,
        "mission-test-001",
    ) == set()


def test_inactive_parent_cannot_create_delegation(setup_delegation):
    registry, service, parent, child = setup_delegation

    parent.is_active = False

    with pytest.raises(HTTPException) as exc:
        service.create_delegation(
            DelegationCreate(
                parent_agent_id=parent.id,
                child_agent_id=child.id,
                mission_id="mission-test-001",
                delegated_permissions=["s3.read"],
            )
        )

    assert exc.value.status_code == 403
    assert exc.value.detail == (
        "Inactive agents cannot participate in delegation"
    )


def test_inactive_child_cannot_receive_delegation(setup_delegation):
    registry, service, parent, child = setup_delegation

    child.is_active = False

    with pytest.raises(HTTPException) as exc:
        service.create_delegation(
            DelegationCreate(
                parent_agent_id=parent.id,
                child_agent_id=child.id,
                mission_id="mission-test-001",
                delegated_permissions=["s3.read"],
            )
        )

    assert exc.value.status_code == 403
    assert exc.value.detail == (
        "Inactive agents cannot participate in delegation"
    )


def test_effective_permissions_are_isolated_between_missions(
    setup_delegation,
):
    registry, service, parent, child = setup_delegation

    other_root = registry.create_agent(
        AgentCreate(
            name="Other Mission Root",
            owner="Security Team",
            allowed_tools=["s3.read", "s3.list"],
        )
    )

    service.register_mission_root(
        mission_id="mission-B",
        agent_id=other_root.id,
    )

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    assert service.get_effective_permissions(
        child.id,
        "mission-test-001",
    ) == {"s3.read"}

    assert service.get_effective_permissions(
        child.id,
        "mission-B",
    ) == set()


def test_delegation_rejects_permissions_exceeding_child_capabilities(
    setup_delegation,
):
    registry, service, parent, child = setup_delegation

    restricted_child = registry.create_agent(
        AgentCreate(
            name="Restricted Child",
            owner="Security Team",
            allowed_tools=["s3.read"],
        )
    )

    with pytest.raises(HTTPException) as exc:
        service.create_delegation(
            DelegationCreate(
                parent_agent_id=parent.id,
                child_agent_id=restricted_child.id,
                mission_id="mission-test-001",
                delegated_permissions=["s3.read", "s3.list"],
            )
        )

    assert exc.value.status_code == 403
    assert exc.value.detail == (
        "Delegated permissions exceed child agent capabilities"
    )


def test_effective_permissions_are_attenuated_across_delegation_chain(
    setup_delegation,
):
    registry, service, parent, child = setup_delegation

    grandchild = registry.create_agent(
        AgentCreate(
            name="Grandchild Agent",
            owner="Security Team",
            allowed_tools=["s3.read", "s3.list"],
        )
    )

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read", "s3.list"],
        )
    )

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=child.id,
            child_agent_id=grandchild.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    effective_permissions = service.get_effective_permissions(
        grandchild.id,
        "mission-test-001",
    )

    assert effective_permissions == {"s3.read"}
    assert "s3.list" not in effective_permissions

def test_expired_delegation_grants_no_effective_permissions(setup_delegation):
    registry, service, parent, child = setup_delegation

    delegation = service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        )
    )

    assert service.get_effective_permissions(
        child.id,
        "mission-test-001",
    ) == {"s3.read"}

    # Simuler le passage du temps en avançant la date d'expiration.
    delegation.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)

    assert service.get_effective_permissions(
        child.id,
        "mission-test-001",
    ) == set()



def test_expired_delegation_is_excluded_from_graph(setup_delegation):
    registry, service, parent, child = setup_delegation

    delegation = service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        )
    )

    delegation.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)

    graph = service.get_delegation_graph("mission-test-001")

    assert not graph.has_edge(parent.id, child.id)


def test_revoked_delegation_with_future_expiration_is_invalid(setup_delegation):
    registry, service, parent, child = setup_delegation

    delegation = service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        )
    )

    delegation.is_active = False

    assert service.get_effective_permissions(
        child.id,
        "mission-test-001",
    ) == set()

    graph = service.get_delegation_graph("mission-test-001")
    assert not graph.has_edge(parent.id, child.id)


def test_verify_delegation_chain_rejects_expired_delegation(setup_delegation):
    registry, service, parent, child = setup_delegation

    delegation = service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        )
    )

    assert service.verify_delegation_chain(
        child.id,
        "mission-test-001",
    ) is True

    delegation.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)

    assert service.verify_delegation_chain(
        child.id,
        "mission-test-001",
    ) is False


def test_effective_permissions_combine_multiple_valid_delegation_paths(
    setup_delegation,
):
    registry, service, parent, child = setup_delegation

    agent_c = registry.create_agent(
        AgentCreate(
            name="Agent C",
            owner="Security Team",
            allowed_tools=["s3.read", "s3.list"],
        )
    )

    agent_d = registry.create_agent(
        AgentCreate(
            name="Agent D",
            owner="Security Team",
            allowed_tools=["s3.read", "s3.list"],
        )
    )

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=agent_c.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.list"],
        )
    )

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=child.id,
            child_agent_id=agent_d.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=agent_c.id,
            child_agent_id=agent_d.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.list"],
        )
    )

    assert service.get_effective_permissions(
        agent_d.id,
        "mission-test-001",
    ) == {"s3.read", "s3.list"}


def test_revoking_one_delegation_path_preserves_permissions_from_another(
    setup_delegation,
):
    registry, service, parent, child = setup_delegation

    agent_c = registry.create_agent(
        AgentCreate(
            name="Agent C",
            owner="Security Team",
            allowed_tools=["s3.read", "s3.list"],
        )
    )

    agent_d = registry.create_agent(
        AgentCreate(
            name="Agent D",
            owner="Security Team",
            allowed_tools=["s3.read", "s3.list"],
        )
    )

    # A -> B : B reçoit s3.read.
    delegation_a_b = service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    # A -> C : C reçoit s3.list.
    service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=agent_c.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.list"],
        )
    )

    # B -> D : D reçoit s3.read.
    service.create_delegation(
        DelegationCreate(
            parent_agent_id=child.id,
            child_agent_id=agent_d.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    # C -> D : D reçoit s3.list.
    service.create_delegation(
        DelegationCreate(
            parent_agent_id=agent_c.id,
            child_agent_id=agent_d.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.list"],
        )
    )

    assert service.get_effective_permissions(
        agent_d.id,
        "mission-test-001",
    ) == {"s3.read", "s3.list"}

    # Révoquer uniquement le chemin A -> B.
    service.delegations[delegation_a_b.id].is_active = False

    # D perd s3.read, mais conserve s3.list via A -> C -> D.
    assert service.get_effective_permissions(
        agent_d.id,
        "mission-test-001",
    ) == {"s3.list"}


def test_revoke_delegation_successfully(setup_delegation):
    registry, service, parent, child = setup_delegation

    delegation = service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    assert delegation.is_active is True

    revoked = service.revoke_delegation(delegation.id, parent.id)

    assert revoked.is_active is False
    assert revoked.revoked_at is not None
    assert revoked.revoked_at.tzinfo == timezone.utc
    assert delegation.id in service.delegations

    assert service.get_effective_permissions(
        child.id,
        "mission-test-001",
    ) == set()



def test_revoke_delegation_rejects_unauthorized_actor(setup_delegation):
    registry, service, parent, child = setup_delegation

    outsider = registry.create_agent(
        AgentCreate(
            name="Outsider Agent",
            owner="External Team",
            allowed_tools=["s3.read"],
        )
    )

    delegation = service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    with pytest.raises(HTTPException) as exc:
        service.revoke_delegation(delegation.id, outsider.id)

    assert exc.value.status_code == 403
    assert exc.value.detail == "Actor is not authorized to revoke this delegation"
    assert delegation.is_active is True


def test_revoke_descendant_delegation_by_mission_root(setup_delegation):
    registry, service, root, child = setup_delegation

    grandchild = registry.create_agent(
        AgentCreate(
            name="Grandchild Agent",
            owner="Security Team",
            allowed_tools=["s3.read"],
        )
    )

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=root.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    descendant_delegation = service.create_delegation(
        DelegationCreate(
            parent_agent_id=child.id,
            child_agent_id=grandchild.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    revoked = service.revoke_delegation(
        descendant_delegation.id,
        root.id,
    )

    assert revoked.is_active is False
    assert revoked.revoked_by == root.id
    assert revoked.revoked_at is not None


def test_revoke_delegation_rejects_inactive_actor(setup_delegation):
    registry, service, parent, child = setup_delegation

    inactive_actor = registry.create_agent(
        AgentCreate(
            name="Inactive Agent",
            owner="Security Team",
            allowed_tools=["s3.read"],
        )
    )
    inactive_actor.is_active = False

    delegation = service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    with pytest.raises(HTTPException) as exc:
        service.revoke_delegation(delegation.id, inactive_actor.id)

    assert exc.value.status_code == 403
    assert exc.value.detail == "Inactive or unknown actor cannot revoke delegations"
    assert delegation.is_active is True

def test_revoke_nonexistent_delegation_returns_404(setup_delegation):
    _, service, _, _ = setup_delegation

    unknown_id = __import__("uuid").uuid4()

    with pytest.raises(HTTPException) as exc:
        service.revoke_delegation(unknown_id, __import__('uuid').uuid4())

    assert exc.value.status_code == 404


def test_revoke_already_revoked_delegation_returns_409(setup_delegation):
    _, service, parent, child = setup_delegation

    delegation = service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    service.revoke_delegation(delegation.id, parent.id)

    with pytest.raises(HTTPException) as exc:
        service.revoke_delegation(delegation.id, parent.id)

    assert exc.value.status_code == 409


def test_revoke_delegation_http_endpoint(setup_delegation, monkeypatch):
    from fastapi.testclient import TestClient

    from backend.app.main import app

    _, service, parent, child = setup_delegation

    delegation = service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.delegation_service",
        service,
    )

    client = TestClient(app)

    response = client.delete(
        f"/delegations/{delegation.id}",
        headers=_auth_headers(parent.id),
    )

    assert response.status_code == 200
    assert response.json()["is_active"] is False
    assert delegation.id in service.delegations


def test_revoke_nonexistent_delegation_http_returns_404(
    setup_delegation,
    monkeypatch,
):
    from uuid import uuid4

    from fastapi.testclient import TestClient

    from backend.app.main import app

    _, service, parent, _ = setup_delegation

    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.delegation_service",
        service,
    )

    client = TestClient(app)

    response = client.delete(
        f"/delegations/{uuid4()}",
        headers=_auth_headers(parent.id),
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Delegation not found"


def test_revoke_already_revoked_delegation_http_returns_409(
    setup_delegation,
    monkeypatch,
):
    from fastapi.testclient import TestClient

    from backend.app.main import app

    _, service, parent, child = setup_delegation

    delegation = service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    service.revoke_delegation(delegation.id, parent.id)

    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.delegation_service",
        service,
    )

    client = TestClient(app)

    response = client.delete(
        f"/delegations/{delegation.id}",
        headers=_auth_headers(parent.id),
    )

    assert response.status_code == 409
    assert response.json()["detail"] == "Delegation is already revoked"


def test_create_delegation_rejects_mission_without_root(setup_delegation):
    _, service, parent, child = setup_delegation

    with pytest.raises(HTTPException) as exc:
        service.create_delegation(
            DelegationCreate(
                parent_agent_id=parent.id,
                child_agent_id=child.id,
                mission_id="mission-without-root",
                delegated_permissions=["s3.read"],
            )
        )

    assert exc.value.status_code == 409
    assert exc.value.detail == "Mission root is not registered"


def test_create_delegation_http_without_token_returns_403(
    setup_delegation, monkeypatch
):
    from fastapi.testclient import TestClient
    from backend.app.main import app

    _, service, parent, child = setup_delegation

    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.delegation_service",
        service,
    )

    client = TestClient(app)
    response = client.post("/delegations/", json={
        "parent_agent_id": str(parent.id),
        "child_agent_id": str(child.id),
        "mission_id": "mission-test-001",
        "delegated_permissions": ["s3.read"],
    })

    assert response.status_code == 401


def test_create_delegation_http_wrong_parent_returns_403(
    setup_delegation, monkeypatch
):
    from fastapi.testclient import TestClient
    from backend.app.main import app

    _, service, parent, child = setup_delegation

    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.delegation_service",
        service,
    )

    client = TestClient(app)
    response = client.post(
        "/delegations/",
        headers=_auth_headers(parent.id),
        json={
            "parent_agent_id": str(child.id),
            "child_agent_id": str(parent.id),
            "mission_id": "mission-test-001",
            "delegated_permissions": ["s3.read"],
        },
    )

    assert response.status_code == 403


def test_create_delegation_http_wrong_mission_returns_403(
    setup_delegation, monkeypatch
):
    from fastapi.testclient import TestClient
    from backend.app.main import app

    _, service, parent, child = setup_delegation

    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.delegation_service",
        service,
    )

    service.register_mission_root("another-mission", parent.id)

    token = mission_token_service.create_token(
        agent_id=parent.id,
        mission_id="another-mission",
        permissions=["s3.read"],
    )

    client = TestClient(app)
    response = client.post(
        "/delegations/",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "parent_agent_id": str(parent.id),
            "child_agent_id": str(child.id),
            "mission_id": "mission-test-001",
            "delegated_permissions": ["s3.read"],
        },
    )

    assert response.status_code == 403


def test_create_delegation_http_excess_permissions_returns_403(
    setup_delegation, monkeypatch
):
    from fastapi.testclient import TestClient
    from backend.app.main import app

    _, service, parent, child = setup_delegation

    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.delegation_service",
        service,
    )

    client = TestClient(app)
    response = client.post(
        "/delegations/",
        headers=_auth_headers(parent.id),
        json={
            "parent_agent_id": str(parent.id),
            "child_agent_id": str(child.id),
            "mission_id": "mission-test-001",
            "delegated_permissions": ["s3.list"],
        },
    )

    assert response.status_code == 403


def test_create_delegation_http_authorized_request_returns_201(
    setup_delegation, monkeypatch
):
    from fastapi.testclient import TestClient
    from backend.app.main import app

    _, service, parent, child = setup_delegation

    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.delegation_service",
        service,
    )

    client = TestClient(app)
    response = client.post(
        "/delegations/",
        headers=_auth_headers(parent.id),
        json={
            "parent_agent_id": str(parent.id),
            "child_agent_id": str(child.id),
            "mission_id": "mission-test-001",
            "delegated_permissions": ["s3.read"],
        },
    )

    assert response.status_code == 201
    assert response.json()["mission_id"] == "mission-test-001"


def test_list_delegations_http_without_token_returns_401(
    setup_delegation, monkeypatch
):
    from fastapi.testclient import TestClient
    from backend.app.main import app

    _, service, _, _ = setup_delegation

    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.delegation_service",
        service,
    )

    client = TestClient(app)
    response = client.get("/delegations/")

    assert response.status_code == 401


def test_list_delegations_http_filters_by_mission(
    setup_delegation, monkeypatch
):
    from fastapi.testclient import TestClient
    from backend.app.main import app

    _, service, parent, child = setup_delegation

    service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    other_mission_delegation = DelegationCreate(
        parent_agent_id=parent.id,
        child_agent_id=child.id,
        mission_id="another-mission",
        delegated_permissions=["s3.read"],
    )

    # Ajouter une délégation d'une autre mission pour tester le filtrage.
    from backend.app.modules.delegation.schemas import DelegationResponse

    other_delegation = DelegationResponse(
        parent_agent_id=other_mission_delegation.parent_agent_id,
        child_agent_id=other_mission_delegation.child_agent_id,
        mission_id=other_mission_delegation.mission_id,
        delegated_permissions=other_mission_delegation.delegated_permissions,
    )
    service.delegations[other_delegation.id] = other_delegation

    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.delegation_service",
        service,
    )

    client = TestClient(app)
    response = client.get(
        "/delegations/",
        headers=_auth_headers(parent.id),
    )

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["mission_id"] == "mission-test-001"


def test_revoke_delegation_from_another_mission_returns_403(
    setup_delegation,
    monkeypatch,
):
    from fastapi.testclient import TestClient
    from backend.app.main import app

    _, service, parent, child = setup_delegation

    delegation = service.create_delegation(
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
        )
    )

    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.delegation_service",
        service,
    )

    service.register_mission_root("mission-B", parent.id)

    token = mission_token_service.create_token(
        agent_id=parent.id,
        mission_id="mission-B",
        permissions=["s3.read"],
    )

    client = TestClient(app)

    response = client.delete(
        f"/delegations/{delegation.id}",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 403
    assert response.json()["detail"] == (
        "Token does not belong to this delegation mission"
    )

    assert delegation.is_active is True


def test_delegation_create_accepts_none_expiration(setup_delegation):
    _, _, parent, child = setup_delegation

    delegation = DelegationCreate(
        parent_agent_id=parent.id,
        child_agent_id=child.id,
        mission_id="mission-test-001",
        delegated_permissions=["s3.read"],
        expires_at=None,
    )

    assert delegation.expires_at is None


def test_delegation_create_rejects_naive_expiration(setup_delegation):
    from pydantic import ValidationError

    _, _, parent, child = setup_delegation

    with pytest.raises(
        ValidationError,
        match="Expiration date must include a timezone",
    ):
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
            expires_at=datetime.now(),
        )


def test_delegation_create_rejects_past_expiration(setup_delegation):
    from pydantic import ValidationError

    _, _, parent, child = setup_delegation

    with pytest.raises(
        ValidationError,
        match="Expiration date must be in the future",
    ):
        DelegationCreate(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
            expires_at=datetime.now(timezone.utc) - timedelta(hours=1),
        )


def test_delegation_response_rejects_naive_expiration(setup_delegation):
    from pydantic import ValidationError
    from backend.app.modules.delegation.schemas import DelegationResponse

    _, _, parent, child = setup_delegation

    with pytest.raises(
        ValidationError,
        match="Expiration date must include a timezone",
    ):
        DelegationResponse(
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            mission_id="mission-test-001",
            delegated_permissions=["s3.read"],
            expires_at=datetime.now(),
        )


def test_register_mission_root_rejects_empty_mission_id(setup_delegation):
    from fastapi import HTTPException

    _, service, parent, _ = setup_delegation

    with pytest.raises(HTTPException) as exc_info:
        service.register_mission_root("   ", parent.id)

    assert exc_info.value.status_code == 400
    assert exc_info.value.detail == "Mission ID cannot be empty"


def test_register_mission_root_rejects_unknown_agent(setup_delegation):
    from fastapi import HTTPException
    from uuid import uuid4

    _, service, _, _ = setup_delegation

    with pytest.raises(HTTPException) as exc_info:
        service.register_mission_root("mission-unknown", uuid4())

    assert exc_info.value.status_code == 404
    assert exc_info.value.detail == "Agent not found"


def test_register_mission_root_rejects_inactive_agent(setup_delegation):
    from fastapi import HTTPException

    registry, service, _, _ = setup_delegation
    inactive_agent = registry.create_agent(
        AgentCreate(
            name="Inactive Agent",
            owner="Security Team",
            allowed_tools=["s3.read"],
        )
    )
    inactive_agent.is_active = False

    with pytest.raises(HTTPException) as exc_info:
        service.register_mission_root("mission-inactive", inactive_agent.id)

    assert exc_info.value.status_code == 403
    assert exc_info.value.detail == "Inactive agents cannot be mission roots"


def test_register_mission_root_rejects_different_existing_root(
    setup_delegation,
):
    from fastapi import HTTPException

    _, service, parent, child = setup_delegation

    with pytest.raises(HTTPException) as exc_info:
        service.register_mission_root("mission-test-001", child.id)

    assert exc_info.value.status_code == 409
    assert exc_info.value.detail == (
        "A root agent is already registered for this mission"
    )

    assert service.mission_roots["mission-test-001"] == parent.id


def test_path_exists_handles_already_visited_agent(setup_delegation):
    from uuid import uuid4
    from backend.app.modules.delegation.schemas import DelegationResponse

    _, service, parent, child = setup_delegation

    first = DelegationResponse(
        parent_agent_id=parent.id,
        child_agent_id=child.id,
        mission_id="mission-test-001",
        delegated_permissions=["s3.read"],
    )

    second = DelegationResponse(
        parent_agent_id=child.id,
        child_agent_id=parent.id,
        mission_id="mission-test-001",
        delegated_permissions=["s3.read"],
    )

    service.delegations[first.id] = first
    service.delegations[second.id] = second

    result = service._path_exists(
        parent.id,
        uuid4(),
        "mission-test-001",
    )

    assert result is False


def test_security_rejects_wrong_mission_root(setup_delegation, monkeypatch):
    from fastapi.testclient import TestClient
    from backend.app.main import app

    _, service, parent, child = setup_delegation

    token = mission_token_service.create_token(
        agent_id=child.id,
        mission_id="mission-test-001",
        permissions=["s3.read"],
    )

    client = TestClient(app)
    response = client.get(
        "/delegations/",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "Invalid mission actor chain"



def test_mission_lifecycle_end_and_no_reactivation(setup_delegation):
    registry, service, parent, child = setup_delegation
    mission_id = "mission-test-001"

    assert service.is_mission_active(mission_id) is True

    service.end_mission(mission_id, parent.id)

    assert service.is_mission_active(mission_id) is False
    assert service.mission_states[mission_id] == "ENDED"

    # Réenregistrer la même racine ne doit pas réactiver la mission.
    service.register_mission_root(mission_id, parent.id)

    assert service.is_mission_active(mission_id) is False


def test_only_mission_root_can_end_mission(setup_delegation):
    registry, service, parent, child = setup_delegation

    with pytest.raises(HTTPException) as exc:
        service.end_mission("mission-test-001", child.id)

    assert exc.value.status_code == 403
    assert service.is_mission_active("mission-test-001") is True


def test_ending_unknown_mission_returns_404(setup_delegation):
    registry, service, parent, child = setup_delegation

    with pytest.raises(HTTPException) as exc:
        service.end_mission("unknown-mission", parent.id)

    assert exc.value.status_code == 404


def test_ending_mission_twice_returns_409(setup_delegation):
    registry, service, parent, child = setup_delegation
    mission_id = "mission-test-001"

    service.end_mission(mission_id, parent.id)

    with pytest.raises(HTTPException) as exc:
        service.end_mission(mission_id, parent.id)

    assert exc.value.status_code == 409



def test_ended_mission_has_no_effective_permissions(setup_delegation):
    registry, service, parent, child = setup_delegation
    mission_id = "mission-test-001"

    service.end_mission(mission_id, parent.id)

    assert service.get_effective_permissions(parent.id, mission_id) == set()


def test_cannot_create_delegation_after_mission_ends(setup_delegation):
    registry, service, parent, child = setup_delegation
    mission_id = "mission-test-001"

    service.end_mission(mission_id, parent.id)

    data = DelegationCreate(
        parent_agent_id=parent.id,
        child_agent_id=child.id,
        mission_id=mission_id,
        delegated_permissions=["s3.read"],
    )

    with pytest.raises(HTTPException) as exc:
        service.create_delegation(data)

    assert exc.value.status_code == 409


def test_excessive_permissions_emits_detection_event(setup_delegation):
    from lab.detection.events import detection_event_store

    registry, service, parent, child = setup_delegation
    detection_event_store.clear()

    data = DelegationCreate(
        parent_agent_id=parent.id,
        child_agent_id=child.id,
        mission_id="mission-test-001",
        delegated_permissions=["s3.delete"],
    )

    with pytest.raises(HTTPException) as exc:
        service.create_delegation(data)

    assert exc.value.status_code == 403

    events = detection_event_store.events
    assert len(events) == 1

    event = events[0]
    assert event["event_type"] == "excessive_permissions"
    assert event["event_outcome"] == "blocked"
    assert event["agent_id"] == str(parent.id)
    assert event["mission_id"] == "mission-test-001"
    assert event["reason_code"] == "PERMISSION_SCOPE_EXCEEDED"
    assert event["source"] == "delegation_service"
    assert event["requested_permissions"] == ["s3.delete"]
    assert set(event["granted_permissions"]) == {"s3.read", "s3.list"}


def test_delegation_escalation_emits_detection_event(setup_delegation):
    from lab.detection.events import detection_event_store

    registry, service, parent, child = setup_delegation
    detection_event_store.clear()

    grandchild = registry.create_agent(
        AgentCreate(
            name="Grandchild Agent",
            owner="Security Team",
            allowed_tools=["s3.read", "s3.list"],
        )
    )

    first_delegation = DelegationCreate(
        parent_agent_id=parent.id,
        child_agent_id=child.id,
        mission_id="mission-test-001",
        delegated_permissions=["s3.read"],
    )
    service.create_delegation(first_delegation)

    escalation_attempt = DelegationCreate(
        parent_agent_id=child.id,
        child_agent_id=grandchild.id,
        mission_id="mission-test-001",
        delegated_permissions=["s3.list"],
    )

    with pytest.raises(HTTPException) as exc:
        service.create_delegation(escalation_attempt)

    assert exc.value.status_code == 403

    events = detection_event_store.events
    assert len(events) == 1

    event = events[0]
    assert event["event_type"] == "delegation_escalation"
    assert event["event_outcome"] == "blocked"
    assert event["agent_id"] == str(child.id)
    assert event["mission_id"] == "mission-test-001"
    assert event["reason_code"] == "PERMISSION_SCOPE_EXCEEDED"
    assert event["source"] == "delegation_service"
    assert event["requested_permissions"] == ["s3.list"]
    assert event["granted_permissions"] == ["s3.read"]


def test_create_delegation_http_b3_allows_and_audits(
    setup_delegation, monkeypatch
):
    from fastapi.testclient import TestClient
    from backend.app.main import app
    from lab.audit.decisions import decision_audit_store

    _, service, parent, child = setup_delegation

    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.delegation_service",
        service,
    )
    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.settings.AGENTTRACE_GATEWAY_MODE",
        "B3",
    )
    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.settings.AGENTTRACE_GATEWAY_ABLATION",
        "none",
    )

    from lab.gateway.schemas import GatewayDecision

    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.evaluate_delegation_opa",
        lambda request: GatewayDecision(
            outcome="ALLOW",
            rule_id=None,
            reason="Delegation allowed by OPA.",
            evaluated_rules=["R1", "R5", "R6"],
        ),
    )

    decision_audit_store.clear()

    client = TestClient(app)
    response = client.post(
        "/delegations/",
        headers=_auth_headers(parent.id),
        json={
            "parent_agent_id": str(parent.id),
            "child_agent_id": str(child.id),
            "mission_id": "mission-test-001",
            "delegated_permissions": ["s3.read"],
        },
    )

    assert response.status_code == 201

    events = decision_audit_store.events
    assert len(events) == 1
    assert events[0]["mode"] == "B3"
    assert events[0]["tool"] == "delegation.create"
    assert events[0]["outcome"] == "ALLOW"

    decision_audit_store.clear()


def test_create_delegation_http_b3_uses_real_opa_and_audits(
    setup_delegation, monkeypatch
):
    from fastapi.testclient import TestClient
    from backend.app.main import app
    from lab.audit.decisions import decision_audit_store

    _, service, parent, child = setup_delegation

    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.delegation_service",
        service,
    )
    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.settings.AGENTTRACE_GATEWAY_MODE",
        "B3",
    )
    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.settings.AGENTTRACE_GATEWAY_ABLATION",
        "none",
    )

    # Aucun mock de evaluate_delegation_opa :
    # la route doit interroger le véritable service OPA.
    decision_audit_store.clear()

    try:
        client = TestClient(app)
        response = client.post(
            "/delegations/",
            headers=_auth_headers(parent.id),
            json={
                "parent_agent_id": str(parent.id),
                "child_agent_id": str(child.id),
                "mission_id": "mission-test-001",
                "delegated_permissions": ["s3.read"],
            },
        )

        assert response.status_code == 201, response.text

        events = decision_audit_store.events
        assert len(events) == 1
        assert events[0]["mode"] == "B3"
        assert events[0]["tool"] == "delegation.create"
        assert events[0]["outcome"] == "ALLOW"
        assert events[0]["evaluated_rules"] == ["R1", "R5", "R6"]
    finally:
        decision_audit_store.clear()


def test_create_delegation_http_b2_requires_approval(
    setup_delegation, monkeypatch
):
    from fastapi.testclient import TestClient
    from backend.app.main import app
    from lab.audit.decisions import decision_audit_store

    _, service, parent, child = setup_delegation

    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.delegation_service",
        service,
    )
    monkeypatch.setattr(
        "backend.app.modules.delegation.routes.settings.AGENTTRACE_GATEWAY_MODE",
        "B2",
    )

    decision_audit_store.clear()

    client = TestClient(app)
    response = client.post(
        "/delegations/",
        headers=_auth_headers(parent.id),
        json={
            "parent_agent_id": str(parent.id),
            "child_agent_id": str(child.id),
            "mission_id": "mission-test-001",
            "delegated_permissions": ["s3.read"],
        },
    )

    assert response.status_code == 409
    assert "human approval" in response.json()["detail"].lower()

    events = decision_audit_store.events
    assert len(events) == 1
    assert events[0]["mode"] == "B2"
    assert events[0]["outcome"] == "REQUIRE_APPROVAL"

    decision_audit_store.clear()
