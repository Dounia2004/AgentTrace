import json
from urllib.error import URLError

import pytest

from backend.app.modules.intent.providers.ollama import (
    IntentProviderError,
    OllamaIntentProvider,
)


class FakeResponse:
    def __init__(self, data):
        self.data = data

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return self.data


def make_response(proposal):
    return FakeResponse(
        json.dumps({
            "message": {
                "content": json.dumps(proposal)
            }
        }).encode("utf-8")
    )


def test_ollama_provider_returns_valid_proposal(monkeypatch):
    proposal = {
        "scope": ["s3.read"],
        "resources": ["s3://finance/report.pdf"],
        "actions": ["read"],
        "ambiguous": False,
        "ambiguity_reason": "",
    }

    def fake_urlopen(request, timeout):
        payload = json.loads(request.data.decode("utf-8"))
        candidates = json.loads(
            payload["messages"][1]["content"]
        )["allowed_candidates"]

        assert candidates["scope"] == ["s3.read"]
        assert candidates["resources"] == ["s3://finance/report.pdf"]
        assert candidates["actions"] == ["read"]

        return make_response(proposal)

    monkeypatch.setattr(
        "backend.app.modules.intent.providers.ollama.urlopen",
        fake_urlopen,
    )

    provider = OllamaIntentProvider()
    result = provider.propose(
        user_request="Read the finance report",
        allowed_scope=["s3.read"],
        allowed_resources=["s3://finance/report.pdf"],
        allowed_actions=["read"],
    )

    assert result.model_dump() == proposal


def test_ollama_provider_rejects_invalid_proposal(monkeypatch):
    invalid_proposal = {
        "scope": ["s3.delete"],
        "resources": ["s3://finance/report.pdf"],
        "actions": ["read"],
        "ambiguous": False,
        "ambiguity_reason": "",
        "unexpected_field": "not allowed",
    }

    monkeypatch.setattr(
        "backend.app.modules.intent.providers.ollama.urlopen",
        lambda request, timeout: make_response(invalid_proposal),
    )

    provider = OllamaIntentProvider()

    with pytest.raises(IntentProviderError):
        provider.propose(
            user_request="Read the finance report",
            allowed_scope=["s3.read"],
            allowed_resources=["s3://finance/report.pdf"],
            allowed_actions=["read"],
        )


def test_ollama_provider_handles_connection_error(monkeypatch):
    def fake_urlopen(request, timeout):
        raise URLError("Ollama unavailable")

    monkeypatch.setattr(
        "backend.app.modules.intent.providers.ollama.urlopen",
        fake_urlopen,
    )

    provider = OllamaIntentProvider()

    with pytest.raises(IntentProviderError):
        provider.propose(
            user_request="Read the finance report",
            allowed_scope=["s3.read"],
            allowed_resources=["s3://finance/report.pdf"],
            allowed_actions=["read"],
        )


def test_ollama_provider_handles_invalid_json(monkeypatch):
    monkeypatch.setattr(
        "backend.app.modules.intent.providers.ollama.urlopen",
        lambda request, timeout: FakeResponse(b"not-json"),
    )

    provider = OllamaIntentProvider()

    with pytest.raises(IntentProviderError):
        provider.propose(
            user_request="Read the finance report",
            allowed_scope=["s3.read"],
            allowed_resources=["s3://finance/report.pdf"],
            allowed_actions=["read"],
        )
