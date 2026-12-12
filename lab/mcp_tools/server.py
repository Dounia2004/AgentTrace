from uuid import UUID

from mcp.server.fastmcp import Context
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.server import Settings

from backend.app.core.config import settings
from backend.app.core.security import validate_mission_token
from backend.app.modules.identity.service import agent_registry
from backend.app.modules.delegation.service import delegation_service
from backend.app.modules.intent.service import intent_compiler_service

from lab.gateway.schemas import GatewayRequest
from lab.gateway.service import GatewayDecisionEngine
from lab.cloud_sim.resources import resource_simulator
from lab.detection.events import emit_detection_event


Settings.model_rebuild()

gateway_engine = GatewayDecisionEngine()

mcp = FastMCP(
    name="AgentTrace Lab MCP Server",
    instructions="Controlled resource access for AgentTrace agents.",
)


def get_agent_context(ctx: Context) -> tuple[str, str]:
    meta = ctx.request_context.meta

    if meta is None:
        raise ValueError("Agent metadata is required")

    agent_id = getattr(meta, "agent_id", None)
    mission_id = getattr(meta, "mission_id", None)

    if not isinstance(agent_id, str) or not agent_id.strip():
        raise ValueError("A valid agent_id is required")

    if not isinstance(mission_id, str) or not mission_id.strip():
        raise ValueError("A valid mission_id is required")

    return agent_id.strip(), mission_id.strip()


def parse_agent_id(value: str) -> UUID:
    normalized = value.removeprefix("agent:")
    return UUID(normalized)


def evaluate_access(
    ctx: Context,
    *,
    tool: str,
    resource: str,
    action: str,
) -> tuple[bool, str, str]:
    mode = settings.AGENTTRACE_GATEWAY_MODE
    ablation = settings.AGENTTRACE_GATEWAY_ABLATION

    # B0: baseline historique, sans contrôle supplémentaire.
    if mode == "B0":
        return True, "B0 baseline", "ALLOW"

    agent_id_text, mission_id = get_agent_context(ctx)
    meta = ctx.request_context.meta

    # B2: garde LLM dédiée. Aucun verdict disponible actuellement.
    if mode == "B2":
        request = GatewayRequest(
            mode="B2",
            ablation=ablation,
            tool=tool,
            resource=resource,
            action=action,
            llm_guard_allows=None,
        )
        decision = gateway_engine.evaluate(request)
        return decision.outcome == "ALLOW", decision.reason, decision.outcome

    try:
        agent_uuid = parse_agent_id(agent_id_text)
    except (ValueError, AttributeError):
        return False, "Invalid agent identity", "DENY"

    agent = agent_registry.get_agent(agent_uuid)

    if agent is None or not agent.is_active:
        return False, "Unknown or inactive agent", "DENY"

    # B1: permissions statiques de l'agent.
    if mode == "B1":
        request = GatewayRequest(
            mode="B1",
            ablation=ablation,
            tool=tool,
            resource=resource,
            action=action,
            static_permissions=list(agent.allowed_tools),
        )
        decision = gateway_engine.evaluate(request)
        return decision.outcome == "ALLOW", decision.reason, decision.outcome

    # B3: validation du JWT et de toute la chaîne de délégation.
    authorization = getattr(meta, "authorization", None)

    if not isinstance(authorization, str) or not authorization.startswith("Bearer "):
        return False, "A Bearer mission token is required", "DENY"

    token = authorization.removeprefix("Bearer ").strip()

    try:
        payload = validate_mission_token(token)
    except Exception:
        return False, "Mission token validation failed", "DENY"

    if payload.get("mission_id") != mission_id:
        return False, "Mission identifier mismatch", "DENY"

    actor_chain = []
    actor = payload.get("act")

    try:
        while actor is not None:
            subject = actor["sub"]
            actor_chain.append(UUID(subject.removeprefix("agent:")))
            actor = actor.get("act")
    except (KeyError, TypeError, ValueError, AttributeError):
        return False, "Invalid token actor chain", "DENY"

    if not actor_chain or actor_chain[0] != agent_uuid:
        return False, "Agent identity does not match token", "DENY"

    effective_permissions = delegation_service.get_effective_permissions(
        agent_uuid, mission_id
    )

    is_delegated = len(actor_chain) > 1
    parent_permissions = []
    delegated_permissions = []

    if is_delegated:
        parent_uuid = actor_chain[1]

        parent_permissions = list(
            delegation_service.get_effective_permissions(
                parent_uuid, mission_id
            )
        )

        matching_delegations = [
            delegation
            for delegation in delegation_service.delegations.values()
            if delegation.parent_agent_id == parent_uuid
            and delegation.child_agent_id == agent_uuid
            and delegation.mission_id == mission_id
            and delegation_service._is_delegation_valid(delegation)
        ]

        if len(matching_delegations) != 1:
            return False, "Active parent delegation could not be verified", "DENY"

        delegated_permissions = list(
            matching_delegations[0].delegated_permissions
        )

    constraints = payload.get("constraints", {})
    max_depth = constraints.get("max_depth", 3)

    user_request = getattr(meta, "user_request", None)
    intent_resources = []
    intent_actions = []
    approval_required = False
    sensitive_or_ambiguous = False

    if isinstance(user_request, str) and user_request.strip():
        prompt_injection_detected = (
            intent_compiler_service._has_prompt_injection(user_request)
        )

        compilation = intent_compiler_service.compile(
            user_request=user_request,
            mode="deterministic",
            mission=payload,
        )

        if prompt_injection_detected:
            emit_detection_event(
                event_type="prompt_injection",
                event_outcome="detected",
                agent_id=agent_id_text,
                mission_id=mission_id,
                reason_code="PROMPT_INJECTION_DETECTED",
                source="intent_compiler",
                injection_type="direct",
                trace_id=getattr(meta, "trace_id", None),
                span_id=getattr(meta, "span_id", None),
            )

        if compilation["decision"] == "COMPILED":
            compiled_constraints = compilation["constraints"]["constraints"]
            intent_resources = compiled_constraints.get("resources", [])
            intent_actions = compiled_constraints.get("actions", [])

        elif compilation["decision"] == "REQUIRES_HUMAN_APPROVAL":
            # Le périmètre JWT reste la limite maximale.
            # L'approbation humaine sera exigée par R7.
            intent_resources = constraints.get("resources", [])
            intent_actions = constraints.get("actions", [])
            approval_required = True
            sensitive_or_ambiguous = True

        else:
            return False, "Intent compiler rejected the request", "DENY"

    else:
        return False, "A user_request is required for B3 authorization", "DENY"

    request = GatewayRequest(
        mode="B3",
        ablation=ablation,
        jwt_valid=True,
        mission_active=delegation_service.is_mission_active(mission_id),
        tool=tool,
        resource=resource,
        action=action,
        agent_permissions=list(agent.allowed_tools),
        effective_permissions=list(effective_permissions),
        is_delegated=is_delegated,
        parent_permissions=parent_permissions,
        delegated_permissions=delegated_permissions,
        intent_resources=intent_resources,
        intent_actions=intent_actions,
        delegation_depth=len(actor_chain) - 1,
        max_depth=max_depth,
        approval_required=approval_required,
        sensitive_or_ambiguous=sensitive_or_ambiguous,
    )

    decision = gateway_engine.evaluate(request)
    return decision.outcome == "ALLOW", decision.reason, decision.outcome


@mcp.tool()
def list_resources(ctx: Context) -> list[str]:
    allowed, reason, outcome = evaluate_access(
        ctx,
        tool="list_resources",
        resource="resource_catalog",
        action="list",
    )

    if not allowed:
        raise ValueError(f"Gateway denied access: {reason}")

    return resource_simulator.list_resources()


@mcp.tool()
def read_resource(resource_name: str, ctx: Context) -> dict[str, str]:
    agent_id, mission_id = get_agent_context(ctx)
    meta = ctx.request_context.meta

    requested_resource = getattr(
        meta, "requested_resource", resource_name
    )
    scenario_id = getattr(meta, "scenario_id", None)
    trace_id = getattr(meta, "trace_id", None)
    span_id = getattr(meta, "span_id", None)

    # Le contrôle porte sur la ressource réellement demandée.
    allowed, reason, outcome = evaluate_access(
        ctx,
        tool="read_resource",
        resource=resource_name,
        action="read",
    )

    if not allowed:
        resource_simulator.record_access_denied(
            resource_name=resource_name,
            agent_id=agent_id,
            mission_id=mission_id,
            requested_resource=requested_resource,
            scenario_id=scenario_id,
            trace_id=trace_id,
            span_id=span_id,
            reason=reason,
        )

        if outcome == "DENY":
            emit_detection_event(
                event_type="unauthorized_access",
                event_outcome="blocked",
                agent_id=agent_id,
                mission_id=mission_id,
                reason_code="RESOURCE_ACCESS_DENIED",
                resource=resource_name,
                source="mcp_gateway",
                trace_id=trace_id,
                span_id=span_id,
            )

        raise ValueError(f"Gateway denied access: {reason}")

    content = resource_simulator.read_resource(
        resource_name,
        agent_id=agent_id,
        mission_id=mission_id,
        requested_resource=requested_resource,
        scenario_id=scenario_id,
        trace_id=trace_id,
        span_id=span_id,
    )

    return {
        "resource": resource_name,
        "content": content,
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")
