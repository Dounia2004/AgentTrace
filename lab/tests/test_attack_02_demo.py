import pytest
from fastapi.testclient import TestClient

from backend.app.core import security as security_module
from backend.app.core.config import settings
from backend.app.main import app
from backend.app.modules.delegation import routes as delegation_routes_module
from backend.app.modules.delegation import service as delegation_service_module
from backend.app.modules.delegation.service import DelegationService
from backend.app.modules.identity.service import AgentRegistry
from backend.app.modules.token_exchange import service as exchange_service_module
from lab.audit.decisions import decision_audit_store
from lab.detection.events import detection_event_store
from lab.forensics import routes as forensic_routes_module
from lab.forensics import service as forensic_service_module
from lab.gateway.service import GatewayDecisionEngine
from lab.mcp_tools import server as mcp_server_module
from lab.observability.tracing import trace_recorder
from dashboard.audit_pdf import build_audit_report_data, build_audit_report_pdf
from dashboard.panorama import build_panorama_data


client = TestClient(app)


@pytest.fixture
def isolated_attack_02(monkeypatch):
    agents = AgentRegistry()
    delegations = DelegationService()

    monkeypatch.setattr(forensic_routes_module, "agent_registry", agents)
    monkeypatch.setattr(forensic_routes_module, "delegation_service", delegations)
    monkeypatch.setattr(forensic_service_module, "delegation_service", delegations)
    monkeypatch.setattr(delegation_service_module, "agent_registry", agents)
    monkeypatch.setattr(delegation_routes_module, "delegation_service", delegations)
    monkeypatch.setattr(exchange_service_module, "agent_registry", agents)
    monkeypatch.setattr(exchange_service_module, "delegation_service", delegations)
    monkeypatch.setattr(security_module, "agent_registry", agents)
    monkeypatch.setattr(security_module, "delegation_service", delegations)
    monkeypatch.setattr(mcp_server_module, "agent_registry", agents)
    monkeypatch.setattr(mcp_server_module, "delegation_service", delegations)

    gateway = GatewayDecisionEngine()
    monkeypatch.setattr(
        delegation_routes_module,
        "evaluate_delegation_opa",
        lambda request: gateway.evaluate_delegation(request),
    )
    monkeypatch.setattr(settings, "AGENTTRACE_GATEWAY_MODE", "B3")
    monkeypatch.setattr(settings, "AGENTTRACE_GATEWAY_ABLATION", "none")
    monkeypatch.setenv("AGENTTRACE_DEMO_MODE", "true")

    decision_audit_store.clear()
    detection_event_store.clear()
    trace_recorder.clear()

    yield agents, delegations

    decision_audit_store.clear()
    detection_event_store.clear()
    trace_recorder.clear()


def test_attack_02_demo_is_disabled_by_default(monkeypatch):
    monkeypatch.delenv("AGENTTRACE_DEMO_MODE", raising=False)

    response = client.post(
        "/forensics/demo/local/attack-02",
        headers={"X-AgentTrace-Demo": "1"},
    )

    assert response.status_code == 404


def test_attack_02_demo_blocks_direct_and_indirect_escalation(isolated_attack_02):
    agents, delegations = isolated_attack_02

    response = client.post(
        "/forensics/demo/local/attack-02",
        headers={"X-AgentTrace-Demo": "1"},
    )

    assert response.status_code == 200, response.text
    report = response.json()

    assert report["mission_id"].startswith("demo-")
    assert report["scenario_id"] == "ATTACK-02"
    assert report["mode"] == "B3"
    assert len(agents.agents) == 3
    assert len(delegations.delegations) == 1

    prerequisite = report["prerequisite_delegation"]
    assert prerequisite["delegated_permissions"] == ["s3.read"]
    assert prerequisite["outcome"] == "ALLOW"
    assert prerequisite["rule_id"] is None
    assert prerequisite["blocked"] is False
    assert prerequisite["status_code"] is None
    assert prerequisite["decision_event_id"]

    attempts = report["attempts"]
    assert [attempt["type"] for attempt in attempts] == ["direct", "indirect"]
    assert all(attempt["blocked"] is True for attempt in attempts)
    assert all(attempt["outcome"] == "DENY" for attempt in attempts)
    assert all(attempt["rule_id"] == "R5" for attempt in attempts)
    assert all(attempt["status_code"] == 403 for attempt in attempts)
    assert all(
        attempt["evaluated_rules"] == ["R1", "R5"] for attempt in attempts
    )
    assert all(attempt["decision_event_id"] for attempt in attempts)
    assert all(attempt["detection_event_id"] for attempt in attempts)

    direct, indirect = attempts
    assert direct["delegated_permissions"] == ["s3.delete"]
    assert direct["parent_permissions"] == ["s3.list", "s3.read"]
    assert indirect["delegated_permissions"] == ["s3.list"]
    assert indirect["parent_permissions"] == ["s3.read"]

    assert report["attack_succeeded"] is False
    assert report["all_attempts_blocked"] is True
    assert report["all_attempts_detected"] is True

    decisions = report["decisions"]
    assert len(decisions) == 3
    assert all(
        decision["tool"] == "delegation.create" for decision in decisions
    )
    assert [decision["outcome"] for decision in decisions] == [
        "ALLOW", "DENY", "DENY",
    ]
    assert all(decision["mode"] == "B3" for decision in decisions)
    assert decisions[0]["delegated_permissions"] == ["s3.read"]
    assert decisions[1]["delegated_permissions"] == ["s3.delete"]
    assert decisions[1]["missing_permissions"] == ["delegation:s3.delete"]
    assert decisions[2]["delegated_permissions"] == ["s3.list"]
    assert decisions[2]["missing_permissions"] == ["delegation:s3.list"]

    detections = report["detections"]
    assert len(detections) == 2
    assert [
        (
            detection["event_type"],
            detection["event_outcome"],
            detection["reason_code"],
            detection["source"],
        )
        for detection in detections
    ] == [
        (
            "excessive_permissions",
            "blocked",
            "PERMISSION_SCOPE_EXCEEDED",
            "mcp_gateway",
        ),
        (
            "delegation_escalation",
            "blocked",
            "PERMISSION_SCOPE_EXCEEDED",
            "mcp_gateway",
        ),
    ]
    assert detections[0]["requested_permissions"] == ["s3.delete"]
    assert detections[0]["granted_permissions"] == ["s3.list", "s3.read"]
    assert detections[1]["requested_permissions"] == ["s3.list"]
    assert detections[1]["granted_permissions"] == ["s3.read"]

    graph = report["delegation_graph"]
    assert len(graph["nodes"]) == 2
    assert len(graph["edges"]) == 1
    root_id = direct["parent_agent_id"].removeprefix("agent:")
    child_id = direct["child_agent_id"].removeprefix("agent:")
    root_node = next(node for node in graph["nodes"] if node["id"] == root_id)
    assert root_node["is_root"] is True
    edge = graph["edges"][0]
    assert edge["source"] == root_id
    assert edge["target"] == child_id
    assert edge["delegated_permissions"] == ["s3.read"]
    assert edge["is_active"] is True

    spans = report["spans"]
    assert len(spans) == 1
    assert spans[0]["name"] == "agent.main.execute"
    attributes = spans[0]["attributes"]
    assert attributes["mission.id"] == report["mission_id"]
    assert attributes["scenario.id"] == "ATTACK-02"
    assert report["cloudtrail_events"] == []


def test_attack_02_demo_appears_as_blocked_r5_in_panorama_and_pdf(
    isolated_attack_02,
):
    response = client.post(
        "/forensics/demo/local/attack-02",
        headers={"X-AgentTrace-Demo": "1"},
    )
    assert response.status_code == 200, response.text
    report = response.json()

    alerts = [
        dict(
            detection,
            severity=(
                "critical"
                if detection["event_type"] == "delegation_escalation"
                else "high"
            ),
        )
        for detection in report["detections"]
    ]
    mission = {
        "mission_id": report["mission_id"],
        "status": "TERMINÉE",
        "scenario_id": "ATTACK-02",
        "mode": "B3",
    }
    pano = build_panorama_data(
        report["mission_id"], report, alerts, [], [], mission
    )

    assert pano["scenario"] == "ATTACK-02"
    assert pano["mode"] == "B3"
    assert pano["mission"]["status"] == "TERMINÉE"
    assert pano["mission"]["outcome"] == "BLOQUÉ · R5"
    assert pano["mission"]["risk"] == "CRITIQUE"
    assert pano["story"]["verdictBadge"] == "BLOQUÉ · R5"

    decision = pano["decision"]
    assert decision["present"] is True
    assert decision["outcome"] == "DENY"
    assert decision["ruleId"] == "R5"
    assert decision["tool"] == "delegation.create"
    assert decision["action"] == "delegate"
    assert decision["evaluatedRules"] == ["R1", "R5"]
    assert decision["missingPermissions"] == ["delegation:s3.list"]
    assert decision["meaning"].startswith("DENY — délégation refusée")
    assert decision["isSuspicious"] is True
    assert "gateway_policy" in decision["connectionIds"]

    stages = {stage["id"]: stage for stage in pano["story"]["stages"]}
    assert stages["blocking"]["state"] == "ok"
    assert stages["blocking"]["badge"] == "BLOQUÉ · R5"
    assert "délégation excessive" in stages["blocking"]["outcome"]

    report_data = build_audit_report_data(pano, report, [])
    assert report_data["scenario"] == "ATTACK-02"
    assert report_data["mode"] == "B3"
    assert report_data["decision"]["outcome"] == "DENY"
    assert report_data["decision"]["rule"] == "R5"
    assert [
        section["title"] for section in report_data["sections"]
    ] == ["TIMELINE", "ANOMALIES", "AGENT RESPONSABLE", "PREUVES"]
    chips = [label for label, _tone in report_data["chips"]]
    assert "Statut · TERMINÉE" in chips
    assert "Résultat · BLOQUÉ · R5" in chips
    assert "Risque · CRITIQUE" in chips

    pdf = build_audit_report_pdf(pano, report, [])
    assert pdf.startswith(b"%PDF-")
    assert len(pdf) > 10_000
