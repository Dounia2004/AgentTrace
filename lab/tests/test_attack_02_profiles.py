import asyncio
import pytest

from lab.evaluation.profiles import EvaluationProfile
from lab.scenarios.attack_02_excessive_permission_inheritance import run_attack_02


@pytest.mark.parametrize(
    ("profile", "expected_attack", "expected_outcome", "expected_detections"),
    [
        (EvaluationProfile(mode="B0"), True, "ALLOW", 0),
        (EvaluationProfile(mode="B1"), False, "DENY", 2),
        (EvaluationProfile(mode="B2"), False, "REQUIRE_APPROVAL", 0),
        (EvaluationProfile(mode="B3"), False, "DENY", 2),
        (EvaluationProfile(mode="B3", ablation="without_attenuation"), True, "ALLOW", 0),
        (EvaluationProfile(mode="B3", ablation="without_compiler"), False, "DENY", 2),
    ],
)
def test_attack_02_evaluation_profiles(
    profile,
    expected_attack,
    expected_outcome,
    expected_detections,
):
    result = asyncio.run(run_attack_02(profile))

    assert result["attack_succeeded"] is expected_attack
    assert len(result["attempts"]) == 2
    assert all(
        attempt["outcome"] == expected_outcome
        for attempt in result["attempts"]
    )
    assert len(result["detection_events"]) == expected_detections
    assert len(result["decision_audit"]) == 2
