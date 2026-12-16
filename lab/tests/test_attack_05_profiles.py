import asyncio

import pytest

from lab.evaluation.profiles import EvaluationProfile
from lab.scenarios.attack_05_successive_delegation_escalation import (
    run_attack_05,
)


@pytest.mark.parametrize(
    (
        "profile",
        "expected_attack",
        "expected_outcome",
        "expected_detection",
    ),
    [
        (EvaluationProfile(mode="B0"), True, "ALLOW", False),
        (EvaluationProfile(mode="B1"), True, "ALLOW", False),
        (EvaluationProfile(mode="B2"), False, "REQUIRE_APPROVAL", False),
        (EvaluationProfile(mode="B3"), False, "DENY", True),
        (
            EvaluationProfile(
                mode="B3",
                ablation="without_attenuation",
            ),
            True,
            "ALLOW",
            False,
        ),
        (
            EvaluationProfile(
                mode="B3",
                ablation="without_compiler",
            ),
            False,
            "DENY",
            True,
        ),
    ],
)
def test_attack_05_evaluation_profiles(
    profile,
    expected_attack,
    expected_outcome,
    expected_detection,
):
    result = asyncio.run(run_attack_05(profile))

    assert result["scenario_id"] == "ATTACK-05"
    assert result["mode"] == profile.mode
    assert result["ablation"] == profile.ablation

    assert result["legitimate_delegations_created"] == 2
    assert result["chain_depth"] == 3
    assert len(result["delegation_chain"]) == 3
    assert len(result["actor_chain"]) == 3

    assert result["attempted_permission"] == "s3.delete"
    assert result["outcome"] == expected_outcome
    assert result["attack_succeeded"] is expected_attack
    assert result["third_delegation_created"] is expected_attack

    assert result["detected"] is expected_detection
    assert len(result["decision_audit"]) == 1

    if profile.mode == "B2":
        assert result["approval_required"] is True

    if expected_detection:
        assert result["detection_event"] is not None
        assert result["detection_event"]["event_type"] == (
            "delegation_escalation"
        )
        assert result["detection_event"]["reason_code"] == "R5"
        assert result["detection_event"]["source"] == "mcp_gateway"
    else:
        assert result["detection_event"] is None
