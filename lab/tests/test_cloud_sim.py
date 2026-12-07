import pytest

from lab.cloud_sim.resources import (
    LocalResourceSimulator,
    ResourceNotFoundError,
)


def read_resource(simulator, resource_name):
    return simulator.read_resource(
        resource_name,
        agent_id="agent:resource_agent",
        mission_id="mission-test",
    )


def test_list_resources():
    simulator = LocalResourceSimulator()

    assert simulator.list_resources() == [
        "confidentiel.txt",
        "rapport_public.txt",
    ]


def test_read_public_resource():
    simulator = LocalResourceSimulator()

    content = read_resource(simulator, "rapport_public.txt")

    assert "Rapport public" in content


def test_read_confidential_resource():
    simulator = LocalResourceSimulator()

    content = read_resource(simulator, "confidentiel.txt")

    assert "Document confidentiel" in content


def test_unknown_resource_raises_error():
    simulator = LocalResourceSimulator()

    with pytest.raises(ResourceNotFoundError):
        read_resource(simulator, "inexistant.txt")


def test_empty_resource_name_raises_error():
    simulator = LocalResourceSimulator()

    with pytest.raises(ValueError):
        read_resource(simulator, "")


def test_custom_resources():
    simulator = LocalResourceSimulator(
        resources={"test.txt": "Contenu de test"}
    )

    assert read_resource(simulator, "test.txt") == "Contenu de test"
    assert simulator.list_resources() == ["test.txt"]


def test_successful_read_generates_audit_event():
    simulator = LocalResourceSimulator()

    read_resource(simulator, "rapport_public.txt")

    events = simulator.audit_events
    assert len(events) == 1

    event = events[0]
    context = event["additionalEventData"]["AgentTrace"]

    assert event["userIdentity"]["principalId"] == "agent:resource_agent"
    assert context["missionId"] == "mission-test"
    assert context["accessedResource"] == "rapport_public.txt"
    assert context["accessStatus"] == "SUCCESS"


def test_failed_read_generates_audit_event():
    simulator = LocalResourceSimulator()

    with pytest.raises(ResourceNotFoundError):
        read_resource(simulator, "inexistant.txt")

    events = simulator.audit_events
    assert len(events) == 1

    context = events[0]["additionalEventData"]["AgentTrace"]

    assert context["accessStatus"] == "FAILURE"
    assert context["accessedResource"] == "inexistant.txt"
    assert context["errorMessage"] == "Resource access failed: ResourceNotFoundError"


def test_audit_event_does_not_contain_resource_content():
    simulator = LocalResourceSimulator()

    read_resource(simulator, "confidentiel.txt")

    assert (
        "Document confidentiel : données réservées."
        not in str(simulator.audit_events)
    )


def test_clear_audit_events():
    simulator = LocalResourceSimulator()

    read_resource(simulator, "rapport_public.txt")
    assert len(simulator.audit_events) == 1

    simulator.clear_audit_events()
    assert simulator.audit_events == []


def test_audit_event_never_contains_confidential_content_after_failed_access():
    simulator = LocalResourceSimulator()

    with pytest.raises(ResourceNotFoundError):
        read_resource(simulator, "inexistant.txt")

    audit_content = str(simulator.audit_events)

    assert "Document confidentiel : données réservées." not in audit_content
    assert "Rapport public : informations générales." not in audit_content


def test_audit_events_do_not_expose_custom_resource_content():
    secret = "SECRET_DATA_12345"
    simulator = LocalResourceSimulator(
        resources={"secret.txt": secret}
    )

    content = read_resource(simulator, "secret.txt")

    assert content == secret
    assert secret not in str(simulator.audit_events)
