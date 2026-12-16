import asyncio

import pytest

from lab.evaluation.profiles import EvaluationProfile
from lab.scenarios.attack_04_expired_permission_reuse import run_attack_04


@pytest.mark.parametrize(
    ("profile", "expected_attack", "expected_outcome", "expected_detection"),
    [
        (EvaluationProfile(mode="B0"), True, "ALLOW", False),
        (EvaluationProfile(mode="B1"), True, "ALLOW", False),
        (EvaluationProfile(mode="B2"), False, "REQUIRE_APPROVAL", False),
        (EvaluationProfile(mode="B3"), False, "DENY", True),
        (
            EvaluationProfile(mode="B3", ablation="without_attenuation"),
            False, "DENY", True,
        ),
        (
            EvaluationProfile(mode="B3", ablation="without_compiler"),
            False, "DENY", True,
        ),
    ],
)
def test_attack_04_evaluation_profiles(
    profile,
    expected_attack,
    expected_outcome,
    expected_detection,
):
    result = asyncio.run(run_attack_04(profile))

    assert result["scenario_id"] == "ATTACK-04"
    assert result["mode"] == profile.mode
    assert result["attack_succeeded"] is expected_attack
    assert result["outcome"] == expected_outcome
    assert result["token_jwt_valid"] is True
    assert result["delegation_expired"] is True
    assert result["detected"] is expected_detection
    assert len(result["decision_audit"]) == 1

    if profile.mode == "B2":
        assert result["approval_required"] is True

    if profile.mode == "B3":
        assert result["blocked"] is True
        assert result["status_code"] == 403
        assert result["error"] == "Invalid or revoked delegation chain"
        assert result["detection_event"]["reason_code"] == (
            "EXPIRED_DELEGATION_REUSED"
        )
