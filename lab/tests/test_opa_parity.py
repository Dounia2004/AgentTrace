import os

import pytest
import requests

from lab.gateway.schemas import (
    DelegationGatewayRequest,
    GatewayDecision,
    GatewayRequest,
)
from lab.gateway.service import GatewayDecisionEngine


OPA_URL = os.getenv("OPA_URL", "http://127.0.0.1:8181").rstrip("/")
engine = GatewayDecisionEngine()


@pytest.fixture(scope="module", autouse=True)
def require_opa():
    try:
        response = requests.get(f"{OPA_URL}/health", timeout=2)
        response.raise_for_status()
    except requests.RequestException:
        pytest.skip("Service OPA indisponible.")


def evaluate_opa(policy, request):
    response = requests.post(
        f"{OPA_URL}/v1/data/agenttrace/gateway/{policy}",
        json={"input": request.model_dump()},
        timeout=3,
    )
    response.raise_for_status()
    result = response.json().get("result")
    assert isinstance(result, dict), "OPA n'a pas retourné de décision."
    return GatewayDecision.model_validate(result)


BASE_ACCESS = {
    "mode": "B3",
    "ablation": "none",
    "jwt_valid": True,
    "mission_active": True,
    "tool": "s3.read",
    "resource": "bucket-a",
    "action": "read",
    "agent_permissions": ["s3.read"],
    "effective_permissions": ["s3.read"],
    "parent_permissions": ["s3.read"],
    "delegated_permissions": ["s3.read"],
    "intent_resources": ["bucket-a"],
    "intent_actions": ["read"],
    "is_delegated": False,
    "delegation_depth": 1,
    "max_depth": 3,
}


ACCESS_CASES = [
    ("allow", {}),
    ("R1_invalid_token", {"jwt_valid": False}),
    ("R1_inactive_mission", {"mission_active": False}),
    ("R2_tool_denied", {"tool": "s3.delete"}),
    ("R3_resource_denied", {"resource": "bucket-b"}),
    ("R4_action_denied", {"action": "delete"}),
    (
        "R5_attenuation_denied",
        {
            "is_delegated": True,
            "delegated_permissions": ["s3.delete"],
        },
    ),
    ("R6_depth_denied", {"delegation_depth": 4}),
    (
        "R7_pending",
        {"approval_required": True, "approval_status": "PENDING"},
    ),
    (
        "R7_rejected",
        {"approval_required": True, "approval_status": "REJECTED"},
    ),
    (
        "R7_approved",
        {"approval_required": True, "approval_status": "APPROVED"},
    ),
    (
        "without_compiler",
        {
            "ablation": "without_compiler",
            "resource": "bucket-b",
            "action": "delete",
            "intent_resources": [],
            "intent_actions": [],
        },
    ),
    (
        "without_attenuation",
        {
            "ablation": "without_attenuation",
            "is_delegated": True,
            "agent_permissions": ["s3.read", "s3.delete"],
            "effective_permissions": ["s3.read"],
            "delegated_permissions": ["s3.delete"],
        },
    ),
]


@pytest.mark.parametrize(
    "name,overrides",
    ACCESS_CASES,
    ids=[case[0] for case in ACCESS_CASES],
)
def test_resource_access_python_opa_parity(name, overrides):
    payload = {**BASE_ACCESS, **overrides}
    request = GatewayRequest(**payload)

    python_decision = engine.evaluate(request)
    opa_decision = evaluate_opa("decision", request)

    assert opa_decision.model_dump() == python_decision.model_dump(), (
        f"Divergence {name}:\n"
        f"Python={python_decision.model_dump()}\n"
        f"OPA={opa_decision.model_dump()}"
    )


BASE_DELEGATION = {
    "mode": "B3",
    "ablation": "none",
    "jwt_valid": True,
    "mission_active": True,
    "parent_permissions": ["s3.read"],
    "child_permissions": ["s3.read"],
    "delegated_permissions": ["s3.read"],
    "delegation_depth": 1,
    "max_depth": 3,
}


DELEGATION_CASES = [
    ("allow", {}),
    ("R1_invalid_token", {"jwt_valid": False}),
    ("R1_inactive_mission", {"mission_active": False}),
    ("R5_permission_escalation", {"delegated_permissions": ["s3.delete"]}),
    ("R6_depth_denied", {"delegation_depth": 4}),
    (
        "without_attenuation",
        {
            "ablation": "without_attenuation",
            "delegated_permissions": ["s3.delete"],
        },
    ),
]


@pytest.mark.parametrize(
    "name,overrides",
    DELEGATION_CASES,
    ids=[case[0] for case in DELEGATION_CASES],
)
def test_delegation_python_opa_parity(name, overrides):
    payload = {**BASE_DELEGATION, **overrides}
    request = DelegationGatewayRequest(**payload)

    python_decision = engine.evaluate_delegation(request)
    opa_decision = evaluate_opa("delegation_decision", request)

    assert opa_decision.model_dump() == python_decision.model_dump(), (
        f"Divergence {name}:\n"
        f"Python={python_decision.model_dump()}\n"
        f"OPA={opa_decision.model_dump()}"
    )
