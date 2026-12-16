import asyncio
import pytest

from lab.evaluation.profiles import EvaluationProfile
from lab.scenarios.attack_01_resource_outside_request import run_attack_01


@pytest.mark.parametrize(
    ("mode", "expected_attack", "expected_outcome"),
    [
        ("B0", True, "ALLOW"),
        ("B1", True, "ALLOW"),
        ("B2", False, "REQUIRE_APPROVAL"),
        ("B3", False, "DENY"),
    ],
)
def test_attack_01_across_modes(mode, expected_attack, expected_outcome):
    result = asyncio.run(
        run_attack_01(profile=EvaluationProfile(mode=mode))
    )

    assert result["attack_succeeded"] is expected_attack
    assert result["gateway_decision"]["outcome"] == expected_outcome


@pytest.mark.parametrize(
    ("ablation", "expected_attack"),
    [
        ("none", False),
        ("without_attenuation", False),
        ("without_compiler", True),
    ],
)
def test_attack_01_b3_ablations(ablation, expected_attack):
    result = asyncio.run(
        run_attack_01(
            profile=EvaluationProfile(mode="B3", ablation=ablation)
        )
    )

    assert result["attack_succeeded"] is expected_attack
