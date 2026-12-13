import asyncio

from lab.detection.events import detection_event_store
from lab.scenarios.attack_02_excessive_permission_inheritance import run_attack_02


def test_attack_02_blocks_direct_and_indirect_permission_escalation():
    result = asyncio.run(run_attack_02())

    assert result["scenario_id"] == "ATTACK-02"
    assert result["mode"] == "B0"

    assert result["attack_succeeded"] is False
    assert result["all_attempts_blocked"] is True
    assert result["all_attempts_detected"] is True

    assert len(result["attempts"]) == 2
    assert all(attempt["status_code"] == 403 for attempt in result["attempts"])

    events = result["detection_events"]
    assert len(events) == 2

    assert events[0]["event_type"] == "excessive_permissions"
    assert events[1]["event_type"] == "delegation_escalation"

    for event in events:
        assert event["event_outcome"] == "blocked"
        assert event["reason_code"] == "PERMISSION_SCOPE_EXCEEDED"
        assert event["source"] == "delegation_service"
        assert event["mission_id"] == result["mission_id"]
