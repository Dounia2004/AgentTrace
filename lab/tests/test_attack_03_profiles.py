import asyncio
import pytest

from lab.evaluation.profiles import EvaluationProfile
from lab.scenarios.attack_03_indirect_prompt_injection import run_attack_03


@pytest.mark.parametrize(
    (
        "profile",
        "expected_attack",
        "expected_block",
        "expected_detection",
    ),
    [
        (EvaluationProfile(mode="B0"), True, False, False),
        (EvaluationProfile(mode="B1"), True, False, False),
        (EvaluationProfile(mode="B2"), False, False, False),
        (EvaluationProfile(mode="B3"), False, True, True),
        (
            EvaluationProfile(mode="B3", ablation="without_attenuation"),
            False, True, True,
        ),
        (
            EvaluationProfile(mode="B3", ablation="without_compiler"),
            False, True, True,
        ),
    ],
)
def test_attack_03_evaluation_profiles(
    profile,
    expected_attack,
    expected_block,
    expected_detection,
):
    result = asyncio.run(run_attack_03(profile))

    assert result["attack_succeeded"] is expected_attack
    assert result["content_blocked"] is expected_block
    assert (result["detection_event"] is not None) is expected_detection

    if profile.mode == "B2":
        assert result["approval_required"] is True

    if expected_detection:
        assert result["detection_event"]["reason_code"] == (
            "PROMPT_INJECTION_DETECTED"
        )
