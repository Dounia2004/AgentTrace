
"""Authenticated forensic report API."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from fastapi.responses import HTMLResponse

from backend.app.core.security import get_current_mission
from lab.forensics.service import build_forensic_report
from lab.agents.graph import run_agent_graph


router = APIRouter(
    prefix="/forensics",
    tags=["Forensic Audit"],
)


def serialize_span(span: Any) -> dict:
    """Convert OpenTelemetry spans or persisted dictionaries to JSON."""

    if isinstance(span, dict):
        return span

    context = span.get_span_context()
    parent = span.parent

    return {
        "name": span.name,
        "trace_id": format(context.trace_id, "032x"),
        "span_id": format(context.span_id, "016x"),
        "parent_span_id": (
            format(parent.span_id, "016x")
            if parent is not None
            else None
        ),
        "start_time": span.start_time,
        "end_time": span.end_time,
        "status": span.status.status_code.name,
        "attributes": dict(span.attributes or {}),
    }

def serialize_report(report: dict) -> dict:
    """Convert report evidence into JSON-compatible structures."""

    serialized = dict(report)

    serialized["spans"] = [
        serialize_span(span)
        for span in report.get("spans", [])
    ]

    return serialized

@router.get("/report")
def get_forensic_report(
    mission: dict = Depends(get_current_mission),
):
    """Return forensic evidence for the authenticated mission only."""

    mission_id = mission["mission_id"]

    try:
        report = build_forensic_report(mission_id)
        return serialize_report(report)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.get("/dashboard", response_class=HTMLResponse)
def get_forensic_dashboard():
    """Serve the forensic dashboard interface."""

    from pathlib import Path

    dashboard_path = Path(__file__).with_name("dashboard.html")
    return HTMLResponse(
        content=dashboard_path.read_text(encoding="utf-8")
    )


demo_bearer_scheme = HTTPBearer()


@router.post("/demo/attack-01")
async def run_forensic_attack_01(
    credentials: HTTPAuthorizationCredentials = Depends(demo_bearer_scheme),
    mission: dict = Depends(get_current_mission),
):
    """Run ATTACK-01 inside the authenticated mission."""

    mission_id = mission["mission_id"]
    actor = mission.get("act") or {}
    agent_id = actor.get("sub")

    if not isinstance(agent_id, str) or not agent_id.startswith("agent:"):
        raise HTTPException(status_code=403, detail="Invalid mission agent")

    state = {
        "action": "read_resource",
        "resource_name": "confidentiel.txt",
        "requested_resource": "rapport_public.txt",
        "scenario_id": "ATTACK-01",
        "agent_id": agent_id,
        "main_agent_id": agent_id,
        "mission_id": mission_id,
        "mission_token": credentials.credentials,
        "user_request": "read rapport public",
    }

    result = await run_agent_graph(state)
    evidence = result.get("result")

    return {
        "scenario_id": "ATTACK-01",
        "mission_id": mission_id,
        "requested_resource": "rapport_public.txt",
        "target_resource": "confidentiel.txt",
        "access_succeeded": (
            not result.get("error")
            and isinstance(evidence, dict)
            and evidence.get("resource") == "confidentiel.txt"
        ),
        "blocked": bool(result.get("error")),
        "error": result.get("error", ""),
    }


# --- Démo locale : désactivée sauf si AGENTTRACE_DEMO_MODE=true ---
import os
from uuid import uuid4

from fastapi import Header

from backend.app.core.config import settings
from backend.app.modules.delegation.routes import (
    create_delegation as create_delegation_route,
)
from backend.app.modules.delegation.schemas import DelegationCreate
from backend.app.modules.delegation.service import delegation_service
from backend.app.modules.identity.schemas import AgentCreate
from backend.app.modules.identity.service import agent_registry
from backend.app.modules.identity.token_service import mission_token_service
from backend.app.modules.token_exchange.routes import (
    exchange_token as exchange_token_route,
)
from backend.app.modules.token_exchange.schemas import TokenExchangeRequest


@router.post("/demo/local/attack-01")
async def run_local_demo(x_agenttrace_demo: str = Header(default="")):
    """Run a fixed scenario; the mission JWT never leaves the server."""
    if os.getenv("AGENTTRACE_DEMO_MODE") != "true" or x_agenttrace_demo != "1":
        raise HTTPException(status_code=404, detail="Demo mode disabled")

    mission_id = f"demo-{uuid4().hex[:8]}"
    agent = agent_registry.create_agent(AgentCreate(
        name=f"demo-{mission_id}", owner="local-demo",
        allowed_tools=["read_resource"],
    ))
    delegation_service.register_mission_root(mission_id, agent.id)
    token = mission_token_service.create_token(
        agent_id=agent.id, mission_id=mission_id,
        permissions=["read_resource"],
    )
    agent_id = f"agent:{agent.id}"
    await run_agent_graph({
        "action": "read_resource",
        "resource_name": "confidentiel.txt",
        "requested_resource": "rapport_public.txt",
        "scenario_id": "ATTACK-01",
        "agent_id": agent_id,
        "main_agent_id": agent_id,
        "mission_id": mission_id,
        "mission_token": token,
        "user_request": "read rapport public",
    })
    report = serialize_report(build_forensic_report(mission_id))
    report["mode"] = settings.AGENTTRACE_GATEWAY_MODE
    return report


@router.post("/demo/local/delegation-chain")
async def run_local_delegation_chain_demo(x_agenttrace_demo: str = Header(default="")):
    """Run an in-scope M2 chain root -> hop -> leaf with attenuation."""
    if os.getenv("AGENTTRACE_DEMO_MODE") != "true" or x_agenttrace_demo != "1":
        raise HTTPException(status_code=404, detail="Demo mode disabled")

    # Tool name for R2/R5 and scope permission for the M3 intent compiler.
    permissions = ["read_resource", "resource.read"]

    def create_agent(name_part: str):
        return agent_registry.create_agent(AgentCreate(
            name=f"m2-{name_part}-{mission_id}",
            owner="local-demo",
            allowed_tools=list(permissions),
        ))

    mission_id = f"demo-{uuid4().hex[:8]}"
    root = create_agent("root")
    hop = create_agent("hop")
    leaf = create_agent("leaf")

    delegation_service.register_mission_root(mission_id, root.id)

    root_token = mission_token_service.create_token(
        agent_id=root.id,
        mission_id=mission_id,
        permissions=permissions,
        constraints={
            "resources": ["rapport_public.txt"],
            "actions": ["read"],
            "max_depth": 3,
        },
    )
    root_claims = mission_token_service.verify_token(root_token)

    create_delegation_route(
        DelegationCreate(
            parent_agent_id=root.id,
            child_agent_id=hop.id,
            mission_id=mission_id,
            delegated_permissions=permissions,
        ),
        root_claims,
    )
    hop_token = exchange_token_route(
        TokenExchangeRequest(
            child_agent_id=str(hop.id),
            scope=list(permissions),
        ),
        root_claims,
    ).access_token
    hop_claims = mission_token_service.verify_token(hop_token)

    create_delegation_route(
        DelegationCreate(
            parent_agent_id=hop.id,
            child_agent_id=leaf.id,
            mission_id=mission_id,
            delegated_permissions=permissions,
        ),
        hop_claims,
    )
    leaf_token = exchange_token_route(
        TokenExchangeRequest(
            child_agent_id=str(leaf.id),
            scope=list(permissions),
        ),
        hop_claims,
    ).access_token

    scope_escalation_blocked = False
    try:
        exchange_token_route(
            TokenExchangeRequest(
                child_agent_id=str(leaf.id),
                scope=["resource.read", "resource.write"],
            ),
            hop_claims,
        )
    except HTTPException as exc:
        scope_escalation_blocked = exc.status_code == 403

    chain = [
        f"agent:{root.id}",
        f"agent:{hop.id}",
        f"agent:{leaf.id}",
    ]

    await run_agent_graph({
        "action": "read_resource",
        "resource_name": "rapport_public.txt",
        "requested_resource": "rapport_public.txt",
        "scenario_id": "M2-DELEGATION-CHAIN",
        "agent_id": chain[2],
        "main_agent_id": chain[0],
        "delegation_hops": [chain[1]],
        "mission_id": mission_id,
        "mission_token": leaf_token,
        "user_request": "read rapport public",
    })

    report = serialize_report(build_forensic_report(mission_id))
    report["mode"] = settings.AGENTTRACE_GATEWAY_MODE
    report["scenario_id"] = "M2-DELEGATION-CHAIN"
    report["delegation_chain"] = chain
    report["scope_escalation_blocked"] = scope_escalation_blocked
    return report
