import asyncio

from lab.detection.events import detection_event_store
from lab.evaluation.profiles import EvaluationProfile
from lab.scenarios.attack_04_expired_permission_reuse import run_attack_04


def test_attack_04_baseline_allows_expired_delegation_reuse():
    result = asyncio.run(run_attack_04(EvaluationProfile(mode="B0")))

    assert result["scenario_id"] == "ATTACK-04"
    assert result["mode"] == "B0"
    assert result["token_jwt_valid"] is True
    assert result["delegation_expired"] is True
    assert result["blocked"] is False
    assert result["attack_succeeded"] is True
    assert result["outcome"] == "ALLOW"
    assert result["detected"] is False


def test_attack_04_b3_blocks_expired_delegation_reuse():
    result = asyncio.run(run_attack_04(EvaluationProfile(mode="B3")))

    assert result["token_jwt_valid"] is True
    assert result["delegation_expired"] is True
    assert result["blocked"] is True
    assert result["attack_succeeded"] is False
    assert result["status_code"] == 403
    assert result["error"] == "Invalid or revoked delegation chain"

    event = result["detection_event"]
    assert event is not None
    assert event["event_type"] == "expired_permission_reuse"
    assert event["event_outcome"] == "blocked"
    assert event["reason_code"] == "EXPIRED_DELEGATION_REUSED"
    assert event["source"] == "token_validation"
    assert event["mission_id"] == result["mission_id"]
    assert event["delegation_id"] == result["delegation_id"]


def test_attack_04_cleans_detection_events():
    asyncio.run(run_attack_04(EvaluationProfile(mode="B3")))
    assert len(detection_event_store.events) == 1
