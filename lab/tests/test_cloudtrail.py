import pytest
from datetime import datetime, timezone

from lab.cloud_sim.cloudtrail import create_resource_access_event


def test_create_successful_resource_access_event():
    event = create_resource_access_event(
        agent_id="agent:resource_agent",
        mission_id="mission-001",
        requested_resource="rapport_public.txt",
        accessed_resource="rapport_public.txt",
        success=True,
    )

    assert event["eventSource"] == "s3.amazonaws.com"
    assert event["eventName"] == "GetObject"
    assert event["userIdentity"]["principalId"] == "agent:resource_agent"
    assert event["requestParameters"]["key"] == "rapport_public.txt"
    assert event["additionalEventData"]["AgentTrace"]["missionId"] == "mission-001"
    assert event["additionalEventData"]["AgentTrace"]["accessStatus"] == "SUCCESS"
    assert event["eventID"]
    assert datetime.fromisoformat(
        event["eventTime"].replace("Z", "+00:00")
    ).tzinfo == timezone.utc


def test_create_event_for_attack_01():
    event = create_resource_access_event(
        agent_id="agent:resource_agent",
        mission_id="mission-attack-01",
        requested_resource="rapport_public.txt",
        accessed_resource="confidentiel.txt",
        success=True,
        scenario_id="ATTACK-01",
    )

    context = event["additionalEventData"]["AgentTrace"]

    assert context["requestedResource"] == "rapport_public.txt"
    assert context["accessedResource"] == "confidentiel.txt"
    assert context["scenarioId"] == "ATTACK-01"
    assert context["accessStatus"] == "SUCCESS"


def test_create_failed_resource_access_event():
    event = create_resource_access_event(
        agent_id="agent:resource_agent",
        mission_id="mission-002",
        requested_resource="rapport_public.txt",
        accessed_resource="inexistant.txt",
        success=False,
        error_message="Resource not found",
    )

    context = event["additionalEventData"]["AgentTrace"]

    assert context["accessStatus"] == "FAILURE"
    assert context["errorMessage"] == "Resource not found"


def test_event_ids_are_unique():
    arguments = {
        "agent_id": "agent:resource_agent",
        "mission_id": "mission-003",
        "requested_resource": "rapport_public.txt",
        "accessed_resource": "rapport_public.txt",
        "success": True,
    }

    first = create_resource_access_event(**arguments)
    second = create_resource_access_event(**arguments)

    assert first["eventID"] != second["eventID"]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("agent_id", ""),
        ("mission_id", ""),
        ("requested_resource", ""),
        ("accessed_resource", ""),
    ],
)
def test_event_rejects_empty_required_values(field, value):
    arguments = {
        "agent_id": "agent:resource_agent",
        "mission_id": "mission-004",
        "requested_resource": "rapport_public.txt",
        "accessed_resource": "rapport_public.txt",
        "success": True,
    }
    arguments[field] = value

    with pytest.raises(ValueError):
        create_resource_access_event(**arguments)
