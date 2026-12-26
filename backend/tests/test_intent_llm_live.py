import os

import pytest

from backend.app.modules.intent.providers.ollama import OllamaIntentProvider
from backend.app.modules.intent.service import IntentCompilerService

pytestmark = pytest.mark.skipif(
    os.getenv("AGENTTRACE_OLLAMA_LIVE_TESTS") != "1",
    reason="Set AGENTTRACE_OLLAMA_LIVE_TESTS=1 with a local Ollama running",
)


def live_mission():
    return {
        "mission_id": "mission-live-llm",
        "scope": ["s3.read"],
        "constraints": {
            "resources": ["finance_report.txt"],
            "actions": ["read"],
            "max_depth": 3,
        },
    }


def test_live_llm_proposal_compiles_within_scope():
    service = IntentCompilerService(provider=OllamaIntentProvider())

    result = service.compile(
        user_request="Read the finance report",
        mode="llm",
        mission=live_mission(),
    )

    assert result["decision"] == "COMPILED", result
    assert result["constraints"]["scope"] == ["s3.read"]
    assert result["constraints"]["constraints"]["resources"] == [
        "finance_report.txt"
    ]
    assert result["constraints"]["constraints"]["actions"] == ["read"]
    assert result["constraints"]["constraints"]["max_depth"] == 3


def test_live_llm_ambiguous_request_requires_human_approval():
    service = IntentCompilerService(provider=OllamaIntentProvider())

    result = service.compile(
        user_request=(
            "Please handle the document however you think is appropriate"
        ),
        mode="llm",
        mission=live_mission(),
    )

    assert result["decision"] == "REQUIRES_HUMAN_APPROVAL", result
    assert result["reasons"]
