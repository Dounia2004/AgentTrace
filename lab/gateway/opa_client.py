import requests

from backend.app.core.config import settings
from lab.gateway.schemas import GatewayDecision


def _evaluate(policy: str, payload: dict) -> GatewayDecision:
    endpoint = (
        f"{settings.OPA_URL.rstrip('/')}/v1/data/"
        f"agenttrace/gateway/{policy}"
    )

    try:
        response = requests.post(
            endpoint,
            json={"input": payload},
            timeout=3,
        )
        response.raise_for_status()
        result = response.json().get("result")

        if not isinstance(result, dict):
            raise ValueError("OPA returned no valid decision")

        return GatewayDecision.model_validate(result)

    except Exception as exc:
        return GatewayDecision(
            outcome="DENY",
            rule_id="OPA_UNAVAILABLE",
            reason=f"OPA policy evaluation failed: {type(exc).__name__}.",
            evaluated_rules=[],
        )


def evaluate_access_opa(request) -> GatewayDecision:
    return _evaluate("decision", request.model_dump())


def evaluate_delegation_opa(request) -> GatewayDecision:
    return _evaluate("delegation_decision", request.model_dump())
