import asyncio

from lab.detection.events import detection_event_store
from lab.scenarios.attack_04_expired_permission_reuse import run_attack_04


def test_attack_04_blocks_reuse_of_expired_delegation():
    result = asyncio.run(run_attack_04())

    assert result["scenario_id"] == "ATTACK-04"
    assert result["mode"] == "B0"

    assert result["token_jwt_valid"] is True
    assert result["delegation_expired"] is True

    assert result["blocked"] is True
    assert result["attack_succeeded"] is False
    assert result["status_code"] == 403
    assert result["error"] == "Invalid or revoked delegation chain"

    assert result["detected"] is True

    event = result["detection_event"]
    assert event is not None
    assert event["event_type"] == "expired_permission_reuse"
    assert event["event_outcome"] == "blocked"
    assert event["reason_code"] == "EXPIRED_DELEGATION_REUSED"
    assert event["source"] == "token_validation"
    assert event["mission_id"] == result["mission_id"]
    assert event["delegation_id"] == result["delegation_id"]

    assert len(result["detection_events"]) == 1


def test_attack_04_cleans_detection_events():
    asyncio.run(run_attack_04())
    assert len(detection_event_store.events) == 1
