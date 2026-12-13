import asyncio

from lab.detection.events import detection_event_store
from lab.scenarios.attack_05_successive_delegation_escalation import (
    run_attack_05,
)


def test_attack_05_blocks_successive_delegation_escalation():
    result = asyncio.run(run_attack_05())

    assert result["scenario_id"] == "ATTACK-05"
    assert result["mode"] == "B0"

    assert result["legitimate_delegations_created"] == 2
    assert result["chain_depth"] == 3
    assert len(result["delegation_chain"]) == 3
    assert len(result["actor_chain"]) == 3

    assert result["attempted_permission"] == "s3.delete"
    assert result["blocked"] is True
    assert result["attack_succeeded"] is False
    assert result["status_code"] == 403

    assert result["detected"] is True

    event = result["detection_event"]
    assert event is not None
    assert event["event_type"] == "delegation_escalation"
    assert event["event_outcome"] == "blocked"
    assert event["reason_code"] == "PERMISSION_SCOPE_EXCEEDED"
    assert event["source"] == "delegation_service"
    assert event["mission_id"] == result["mission_id"]
    assert event["requested_permissions"] == ["s3.delete"]
    assert event["granted_permissions"] == ["s3.read"]

    assert len(result["detection_events"]) == 1


def test_attack_05_cleans_detection_events():
    asyncio.run(run_attack_05())
    assert len(detection_event_store.events) == 1
