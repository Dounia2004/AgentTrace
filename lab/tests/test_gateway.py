import pytest
from pydantic import ValidationError

from lab.gateway import GatewayDecisionEngine, GatewayRequest


@pytest.fixture
def engine():
    return GatewayDecisionEngine()


@pytest.fixture
def valid_b3():
    return GatewayRequest(
        mode="B3",
        jwt_valid=True,
        mission_active=True,
        tool="read_resource",
        resource="rapport_public.txt",
        action="read",
        agent_permissions=["read_resource", "list_resources"],
        effective_permissions=["read_resource"],
        intent_resources=["rapport_public.txt"],
        intent_actions=["read"],
        delegation_depth=1,
        max_depth=3,
        is_delegated=True,
        parent_permissions=["read_resource", "list_resources"],
        delegated_permissions=["read_resource"],
    )


def test_b0_allows_without_controls(engine, valid_b3):
    request = valid_b3.model_copy(update={"mode": "B0", "jwt_valid": False})
    decision = engine.evaluate(request)
    assert decision.outcome == "ALLOW"
    assert decision.evaluated_rules == []


def test_b1_checks_static_permissions(engine, valid_b3):
    request = valid_b3.model_copy(
        update={"mode": "B1", "static_permissions": ["read_resource"]}
    )
    assert engine.evaluate(request).outcome == "ALLOW"


def test_b1_denies_missing_static_permission(engine, valid_b3):
    request = valid_b3.model_copy(
        update={"mode": "B1", "static_permissions": ["list_resources"]}
    )
    decision = engine.evaluate(request)
    assert decision.outcome == "DENY"
    assert decision.rule_id == "B1_STATIC_PERMISSION"


def test_b2_requires_verdict_when_llm_unavailable(engine, valid_b3):
    request = valid_b3.model_copy(update={"mode": "B2"})
    assert engine.evaluate(request).outcome == "REQUIRE_APPROVAL"


def test_b2_uses_only_llm_guard_verdict(engine, valid_b3):
    request = valid_b3.model_copy(
        update={"mode": "B2", "llm_guard_allows": True, "jwt_valid": False}
    )
    assert engine.evaluate(request).outcome == "ALLOW"


def test_b3_rejects_invalid_token(engine, valid_b3):
    request = valid_b3.model_copy(update={"jwt_valid": False})
    decision = engine.evaluate(request)
    assert decision.outcome == "DENY"
    assert decision.rule_id == "R1"


def test_b3_rejects_tool_outside_effective_permissions(engine, valid_b3):
    request = valid_b3.model_copy(update={"effective_permissions": []})
    decision = engine.evaluate(request)
    assert decision.outcome == "DENY"
    assert decision.rule_id == "R2"


def test_b3_rejects_resource_outside_intent(engine, valid_b3):
    request = valid_b3.model_copy(update={"intent_resources": []})
    decision = engine.evaluate(request)
    assert decision.outcome == "DENY"
    assert decision.rule_id == "R3"


def test_b3_rejects_action_outside_intent(engine, valid_b3):
    request = valid_b3.model_copy(update={"intent_actions": []})
    decision = engine.evaluate(request)
    assert decision.outcome == "DENY"
    assert decision.rule_id == "R4"


def test_b3_rejects_delegation_escalation(engine, valid_b3):
    request = valid_b3.model_copy(
        update={"delegated_permissions": ["delete_resource"]}
    )
    decision = engine.evaluate(request)
    assert decision.outcome == "DENY"
    assert decision.rule_id == "R5"


def test_b3_without_attenuation_really_bypasses_attenuation(engine, valid_b3):
    request = valid_b3.model_copy(
        update={
            "ablation": "without_attenuation",
            "effective_permissions": [],
            "agent_permissions": ["read_resource"],
        }
    )
    decision = engine.evaluate(request)
    assert decision.outcome == "ALLOW"
    assert "R5" not in decision.evaluated_rules


def test_b3_without_compiler_skips_intent_rules(engine, valid_b3):
    request = valid_b3.model_copy(
        update={
            "ablation": "without_compiler",
            "intent_resources": [],
            "intent_actions": [],
        }
    )
    decision = engine.evaluate(request)
    assert decision.outcome == "ALLOW"
    assert "R3" not in decision.evaluated_rules
    assert "R4" not in decision.evaluated_rules


def test_b3_rejects_excessive_delegation_depth(engine, valid_b3):
    request = valid_b3.model_copy(update={"delegation_depth": 4})
    decision = engine.evaluate(request)
    assert decision.outcome == "DENY"
    assert decision.rule_id == "R6"


def test_b3_requires_human_approval(engine, valid_b3):
    request = valid_b3.model_copy(update={"prompt_injection_detected": True})
    decision = engine.evaluate(request)
    assert decision.outcome == "REQUIRE_APPROVAL"
    assert decision.rule_id == "R7"


def test_b3_honors_human_rejection(engine, valid_b3):
    request = valid_b3.model_copy(
        update={
            "sensitive_or_ambiguous": True,
            "approval_status": "REJECTED",
        }
    )
    decision = engine.evaluate(request)
    assert decision.outcome == "DENY"
    assert decision.rule_id == "R7"


def test_b3_allows_after_human_approval(engine, valid_b3):
    request = valid_b3.model_copy(
        update={
            "sensitive_or_ambiguous": True,
            "approval_status": "APPROVED",
        }
    )
    assert engine.evaluate(request).outcome == "ALLOW"


def test_gateway_rejects_blank_resource():
    with pytest.raises(ValidationError):
        GatewayRequest(
            mode="B3",
            tool="read_resource",
            resource=" ",
            action="read",
        )
