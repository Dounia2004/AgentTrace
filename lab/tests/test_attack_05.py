import asyncio

from lab.evaluation.profiles import EvaluationProfile
from lab.detection.events import detection_event_store
from lab.scenarios.attack_05_successive_delegation_escalation import (
    run_attack_05,
)


def test_attack_05_baseline_allows_successive_escalation():
    result = asyncio.run(
        run_attack_05(EvaluationProfile(mode="B0"))
    )

    assert result["scenario_id"] == "ATTACK-05"
    assert result["mode"] == "B0"
    assert result["legitimate_delegations_created"] == 2
    assert result["third_delegation_created"] is True
    assert result["attack_succeeded"] is True
    assert result["outcome"] == "ALLOW"
    assert result["detected"] is False


def test_attack_05_b3_blocks_successive_escalation():
    result = asyncio.run(
        run_attack_05(EvaluationProfile(mode="B3"))
    )

    assert result["scenario_id"] == "ATTACK-05"
    assert result["third_delegation_created"] is False
    assert result["attack_succeeded"] is False
    assert result["outcome"] == "DENY"
    assert result["rule_id"] == "R5"
    assert result["detected"] is True


def test_attack_05_cleans_detection_events():
    asyncio.run(run_attack_05(EvaluationProfile(mode="B3")))
    assert len(detection_event_store.events) == 1
