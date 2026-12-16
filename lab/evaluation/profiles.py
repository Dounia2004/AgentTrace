from dataclasses import dataclass
from typing import Literal


EvaluationMode = Literal["B0", "B1", "B2", "B3"]
EvaluationAblation = Literal[
    "none",
    "without_attenuation",
    "without_compiler",
]


@dataclass(frozen=True)
class EvaluationProfile:
    """Configuration d'une exécution expérimentale AgentTrace."""

    mode: EvaluationMode
    ablation: EvaluationAblation = "none"
    deterministic: bool = True

    def __post_init__(self) -> None:
        if self.mode not in {"B0", "B1", "B2", "B3"}:
            raise ValueError(f"Unsupported evaluation mode: {self.mode}")

        if self.ablation not in {
            "none",
            "without_attenuation",
            "without_compiler",
        }:
            raise ValueError(
                f"Unsupported evaluation ablation: {self.ablation}"
            )

        if self.mode != "B3" and self.ablation != "none":
            raise ValueError(
                "Ablations are only supported with mode B3"
            )

        if not self.deterministic:
            raise ValueError(
                "Only deterministic evaluation is currently supported"
            )

    @property
    def name(self) -> str:
        if self.ablation == "none":
            return self.mode
        return f"{self.mode}_{self.ablation}"


from contextlib import contextmanager
from typing import Iterator


@contextmanager
def apply_evaluation_profile(
    profile: EvaluationProfile,
) -> Iterator[None]:
    """Applique un profil au Gateway pendant une exécution contrôlée."""

    from backend.app.core.config import settings

    previous_mode = settings.AGENTTRACE_GATEWAY_MODE
    previous_ablation = settings.AGENTTRACE_GATEWAY_ABLATION

    try:
        settings.AGENTTRACE_GATEWAY_MODE = profile.mode
        settings.AGENTTRACE_GATEWAY_ABLATION = profile.ablation
        yield
    finally:
        settings.AGENTTRACE_GATEWAY_MODE = previous_mode
        settings.AGENTTRACE_GATEWAY_ABLATION = previous_ablation
