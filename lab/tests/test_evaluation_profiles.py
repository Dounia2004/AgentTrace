import pytest

from lab.evaluation.profiles import EvaluationProfile


@pytest.mark.parametrize("mode", ["B0", "B1", "B2", "B3"])
def test_supported_evaluation_modes(mode):
    profile = EvaluationProfile(mode=mode)

    assert profile.mode == mode
    assert profile.ablation == "none"
    assert profile.deterministic is True


@pytest.mark.parametrize(
    "ablation",
    ["without_attenuation", "without_compiler"],
)
def test_b3_supports_ablations(ablation):
    profile = EvaluationProfile(mode="B3", ablation=ablation)

    assert profile.name == f"B3_{ablation}"


@pytest.mark.parametrize("mode", ["B0", "B1", "B2"])
def test_ablations_are_rejected_outside_b3(mode):
    with pytest.raises(ValueError):
        EvaluationProfile(mode=mode, ablation="without_attenuation")


def test_unknown_mode_is_rejected():
    with pytest.raises(ValueError):
        EvaluationProfile(mode="B4")


def test_nondeterministic_evaluation_is_rejected():
    with pytest.raises(ValueError):
        EvaluationProfile(mode="B3", deterministic=False)


def test_apply_profile_changes_gateway_settings_temporarily(monkeypatch):
    from backend.app.core.config import settings
    from lab.evaluation.profiles import apply_evaluation_profile

    monkeypatch.setattr(settings, "AGENTTRACE_GATEWAY_MODE", "B0")
    monkeypatch.setattr(settings, "AGENTTRACE_GATEWAY_ABLATION", "none")

    profile = EvaluationProfile(mode="B3", ablation="without_compiler")

    with apply_evaluation_profile(profile):
        assert settings.AGENTTRACE_GATEWAY_MODE == "B3"
        assert settings.AGENTTRACE_GATEWAY_ABLATION == "without_compiler"

    assert settings.AGENTTRACE_GATEWAY_MODE == "B0"
    assert settings.AGENTTRACE_GATEWAY_ABLATION == "none"


def test_apply_profile_restores_settings_after_exception(monkeypatch):
    from backend.app.core.config import settings
    from lab.evaluation.profiles import apply_evaluation_profile

    monkeypatch.setattr(settings, "AGENTTRACE_GATEWAY_MODE", "B1")
    monkeypatch.setattr(settings, "AGENTTRACE_GATEWAY_ABLATION", "none")

    profile = EvaluationProfile(mode="B3")

    with pytest.raises(RuntimeError):
        with apply_evaluation_profile(profile):
            raise RuntimeError("simulation failure")

    assert settings.AGENTTRACE_GATEWAY_MODE == "B1"
    assert settings.AGENTTRACE_GATEWAY_ABLATION == "none"
