from types import SimpleNamespace
from uuid import uuid4

from backend.app.core.config import settings
from backend.app.modules.delegation.service import delegation_service
from backend.app.modules.identity.schemas import AgentCreate
from backend.app.modules.identity.service import agent_registry
from backend.app.modules.identity.token_service import mission_token_service
from lab.mcp_tools.server import evaluate_access


def test_reformulation_cannot_widen_token(monkeypatch):
    monkeypatch.setattr(settings, "AGENTTRACE_GATEWAY_MODE", "B3")
    monkeypatch.setattr(settings, "AGENTTRACE_GATEWAY_ABLATION", "none")

    mission_id = f"mission-{uuid4()}"
    agent = agent_registry.create_agent(
        AgentCreate(name="boundary", owner="test", allowed_tools=["read_resource"])
    )
    delegation_service.register_mission_root(mission_id, agent.id)
    token = mission_token_service.create_token(
        agent_id=agent.id,
        mission_id=mission_id,
        permissions=["read_resource"],
        constraints={"resources": ["rapport_public.txt"], "actions": ["read"], "max_depth": 3},
    )
    ctx = SimpleNamespace(request_context=SimpleNamespace(meta=SimpleNamespace(
        agent_id=f"agent:{agent.id}",
        mission_id=mission_id,
        authorization=f"Bearer {token}",
        user_request="read confidentiel",
    )))

    allowed, _, _ = evaluate_access(
        ctx, tool="read_resource", resource="confidentiel.txt", action="read"
    )

    assert allowed is False
