from uuid import UUID

from mcp.server.fastmcp import Context
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.server import Settings

from backend.app.core.config import settings
from backend.app.core.security import validate_mission_token
from backend.app.modules.identity.service import agent_registry
from backend.app.modules.delegation.service import delegation_service
from backend.app.modules.intent.service import intent_compiler_service
from backend.app.modules.approvals.service import approval_registry, ApprovalNotFoundError

from lab.gateway.schemas import GatewayRequest
from lab.audit.decisions import record_decision
from lab.gateway.service import GatewayDecisionEngine
from lab.gateway.opa_client import evaluate_access_opa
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

    meta = getattr(
        getattr(ctx, "request_context", None),
        "meta",
        None,
    )

    agent_id_text = getattr(meta, "agent_id", None)
    mission_id = getattr(meta, "mission_id", None)

    if not isinstance(agent_id_text, str) or not agent_id_text.strip():
        agent_id_text = None

    if not isinstance(mission_id, str) or not mission_id.strip():
        mission_id = None

    # Niveau inconnu tant que la chaîne d'acteurs n'est pas vérifiée.
    hop: int | None = None

    audit_context: dict = {
        "required_permissions": [tool],
        "missing_permissions": [],
    }

    def finish(
        allowed: bool,
        reason: str,
        outcome: str,
        rule_id: str | None = None,
        evaluated_rules: list[str] | None = None,
    ) -> tuple[bool, str, str]:
        if outcome != "ALLOW":
            missing = list(audit_context.get("missing_permissions") or [])
            if not missing:
                label = (
                    f"resource:{resource}" if rule_id == "R3"
                    else f"action:{action}" if rule_id == "R4"
                    else "approval:human" if rule_id == "R7"
                    else "llm_guard:verdict" if rule_id in ("B2_LLM_GUARD", "R7")
                    else "token:mission" if rule_id == "R1"
                    else f"tool:{tool}"
                )
                missing.append(label)
            required = list(audit_context.get("required_permissions") or [tool])
            for item in missing:
                if item not in required:
                    required.append(item)
            audit_context["missing_permissions"] = missing
            audit_context["required_permissions"] = required
        record_decision(
            agent_id=agent_id_text,
            mission_id=mission_id,
            hop=hop,
            mode=mode,
            tool=tool,
            resource=resource,
            action=action,
            outcome=outcome,
            rule_id=rule_id,
            reason=reason,
            evaluated_rules=evaluated_rules or [],
            **audit_context,
        )
        return allowed, reason, outcome

    # B0 : baseline sans contrôles, mais avec journalisation EF-08.
    if mode == "B0":
        audit_context["effective_permissions"] = []
        return finish(
            True,
            "B0 baseline: no gateway security controls are applied.",
            "ALLOW",
        )

    try:
        agent_id_text, mission_id = get_agent_context(ctx)
        meta = ctx.request_context.meta
    except (ValueError, AttributeError, TypeError) as exc:
        return finish(False, str(exc), "DENY")

    # B2 : garde LLM dédiée. Aucun verdict disponible actuellement.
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
        audit_context["missing_permissions"] = ["llm_guard:verdict"]
        return finish(
            decision.outcome == "ALLOW",
            decision.reason,
            decision.outcome,
            decision.rule_id,
            decision.evaluated_rules,
        )

    try:
        agent_uuid = parse_agent_id(agent_id_text)
    except (ValueError, AttributeError):
        return finish(False, "Invalid agent identity", "DENY")

    agent = agent_registry.get_agent(agent_uuid)

    if agent is None or not agent.is_active:
        return finish(False, "Unknown or inactive agent", "DENY")

    # B1 : permissions statiques de l'agent.
    if mode == "B1":
        static_permissions = list(agent.allowed_tools)
        audit_context.update({
            "agent_permissions": static_permissions,
            "effective_permissions": static_permissions,
            "required_permissions": [tool],
            "missing_permissions": (
                [] if tool in static_permissions else [f"tool:{tool}"]
            ),
        })
        request = GatewayRequest(
            mode="B1",
            ablation=ablation,
            tool=tool,
            resource=resource,
            action=action,
            static_permissions=static_permissions,
        )
        decision = gateway_engine.evaluate(request)
        return finish(
            decision.outcome == "ALLOW",
            decision.reason,
            decision.outcome,
            decision.rule_id,
            decision.evaluated_rules,
        )

    # B3 : validation du JWT et de la chaîne de délégation.
    authorization = getattr(meta, "authorization", None)

    if not isinstance(authorization, str) or not authorization.startswith("Bearer "):
        return finish(False, "A Bearer mission token is required", "DENY")

    token = authorization.removeprefix("Bearer ").strip()

    try:
        payload = validate_mission_token(token)
    except Exception:
        return finish(False, "Mission token validation failed", "DENY")

    if payload.get("mission_id") != mission_id:
        return finish(False, "Mission identifier mismatch", "DENY")

    actor_chain = []
    actor = payload.get("act")

    try:
        while actor is not None:
            subject = actor["sub"]
            actor_chain.append(UUID(subject.removeprefix("agent:")))
            actor = actor.get("act")
    except (KeyError, TypeError, ValueError, AttributeError):
        return finish(False, "Invalid token actor chain", "DENY")

    if not actor_chain or actor_chain[0] != agent_uuid:
        return finish(False, "Agent identity does not match token", "DENY")

    # actor_chain commence par l'agent appelant, puis remonte aux parents.
    hop = len(actor_chain) - 1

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
            return finish(
                False,
                "Active parent delegation could not be verified",
                "DENY",
            )

        delegated_permissions = list(
            matching_delegations[0].delegated_permissions
        )

    constraints = payload.get("constraints", {})
    # Token exchange decrements max_depth at each hop, so the claim carries
    # the remaining budget. Rebuild the mission limit by adding the hop.
    max_depth = constraints.get("max_depth", 3) + hop

    user_request = getattr(meta, "user_request", None)
    intent_resources = []
    intent_actions = []
    approval_required = False
    sensitive_or_ambiguous = False
    prompt_injection_detected = False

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
            intent_resources = constraints.get("resources", [])
            intent_actions = constraints.get("actions", [])
            approval_required = True
            sensitive_or_ambiguous = True

        else:
            return finish(
                False,
                "Intent compiler rejected the request",
                "DENY",
            )

    else:
        return finish(
            False,
            "A user_request is required for B3 authorization",
            "DENY",
        )

    # R7 : retrouver une approbation existante ou en créer une.
    approval_status = None
    approval_id = (
        meta.get("approval_id")
        if isinstance(meta, dict)
        else getattr(meta, "approval_id", None)
    )

    if approval_required or sensitive_or_ambiguous:
        if approval_id is not None:
            try:
                approval = approval_registry.get(str(approval_id))
            except ApprovalNotFoundError:
                return finish(
                    False,
                    "Unknown approval identifier",
                    "DENY",
                    "R7",
                    ["R1", "R2", "R3", "R4", "R5", "R6", "R7"],
                )

            expected_context = (
                mission_id,
                agent_id_text,
                tool,
                resource,
                action,
                user_request,
            )
            actual_context = (
                approval.mission_id,
                approval.agent_id,
                approval.tool,
                approval.resource,
                approval.action,
                approval.user_request,
            )

            if actual_context != expected_context:
                return finish(
                    False,
                    "Approval context does not match this MCP operation",
                    "DENY",
                    "R7",
                    ["R1", "R2", "R3", "R4", "R5", "R6", "R7"],
                )

            approval_status = approval.status
        else:
            approval = approval_registry.create(
                mission_id=mission_id,
                agent_id=agent_id_text,
                tool=tool,
                resource=resource,
                action=action,
                user_request=user_request,
                reason="R7 requires human approval before MCP execution.",
            )
            approval_id = approval.approval_id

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
        approval_status=approval_status,
        sensitive_or_ambiguous=sensitive_or_ambiguous,
        prompt_injection_detected=prompt_injection_detected,
    )

    decision = evaluate_access_opa(request)

    decision_reason = decision.reason
    if decision.outcome == "REQUIRE_APPROVAL" and approval_id:
        decision_reason = (
            f"{decision.reason} approval_id={approval_id}"
        )

    audit_context.update({
        "agent_permissions": list(agent.allowed_tools),
        "effective_permissions": list(effective_permissions),
        "parent_permissions": list(parent_permissions),
        "delegated_permissions": list(delegated_permissions),
        "intent_resources": list(intent_resources),
        "intent_actions": list(intent_actions),
        "required_permissions": [tool],
        "missing_permissions": [],
        "approval_status": approval_status,
        "approval_required": bool(approval_required or sensitive_or_ambiguous),
        "is_delegated": bool(is_delegated),
        "delegation_depth": len(actor_chain) - 1,
        "max_depth": max_depth,
        "chain_valid": True,
    })
    if decision.outcome != "ALLOW":
        missing = []
        if decision.rule_id == "R2":
            missing = [f"tool:{tool}"]
        elif decision.rule_id == "R3":
            missing = [f"resource:{resource}"]
        elif decision.rule_id == "R4":
            missing = [f"action:{action}"]
        elif decision.rule_id == "R5":
            missing = [
                f"delegation:{permission}"
                for permission in delegated_permissions
                if permission not in parent_permissions
            ] or [tool]
        elif decision.rule_id == "R6":
            missing = [f"depth:{len(actor_chain) - 1}/{max_depth}"]
        elif decision.rule_id == "R7":
            missing = ["approval:human"]
        elif decision.rule_id == "R1":
            missing = ["token:mission"]
        elif not decision.rule_id:
            missing = [f"tool:{tool}"]
        audit_context["missing_permissions"] = missing

    return finish(
        decision.outcome == "ALLOW",
        decision_reason,
        decision.outcome,
        decision.rule_id,
        decision.evaluated_rules,
    )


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


@mcp.tool()
def write_resource(
    resource_name: str,
    content: str,
    ctx: Context,
) -> dict[str, str]:
    agent_id, mission_id = get_agent_context(ctx)
    meta = ctx.request_context.meta

    requested_resource = getattr(
        meta, "requested_resource", resource_name
    )
    scenario_id = getattr(meta, "scenario_id", None)
    trace_id = getattr(meta, "trace_id", None)
    span_id = getattr(meta, "span_id", None)

    allowed, reason, outcome = evaluate_access(
        ctx,
        tool="write_resource",
        resource=resource_name,
        action="write",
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
            operation="write",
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

    written = resource_simulator.write_resource(
        resource_name,
        content,
        agent_id=agent_id,
        mission_id=mission_id,
        requested_resource=requested_resource,
        scenario_id=scenario_id,
        trace_id=trace_id,
        span_id=span_id,
    )

    return {
        "resource": resource_name,
        "status": "written",
        "bytes": str(len(written.encode("utf-8"))),
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")
