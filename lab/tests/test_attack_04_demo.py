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
from lab.cloud_sim.resources import resource_simulator
from lab.detection.events import detection_event_store
from lab.forensics import routes as forensic_routes_module
from lab.forensics import service as forensic_service_module
from lab.gateway.service import GatewayDecisionEngine
from lab.mcp_tools import server as mcp_server_module
from lab.observability.tracing import trace_recorder
from dashboard.audit_pdf import build_audit_report_data, build_audit_report_pdf
from dashboard.insights import build_evaluation_rows
from dashboard.panorama import build_panorama_data


client = TestClient(app)


@pytest.fixture
def isolated_attack_04(monkeypatch):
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
        mcp_server_module,
        "evaluate_access_opa",
        lambda request: gateway.evaluate(request),
    )
    monkeypatch.setattr(settings, "AGENTTRACE_GATEWAY_MODE", "B3")
    monkeypatch.setattr(settings, "AGENTTRACE_GATEWAY_ABLATION", "none")
    monkeypatch.setenv("AGENTTRACE_DEMO_MODE", "true")

    decision_audit_store.clear()
    detection_event_store.clear()
    trace_recorder.clear()
    resource_simulator.clear_audit_events()

    yield agents, delegations

    decision_audit_store.clear()
    detection_event_store.clear()
    trace_recorder.clear()
    resource_simulator.clear_audit_events()


def test_attack_04_demo_is_disabled_by_default(monkeypatch):
    monkeypatch.delenv("AGENTTRACE_DEMO_MODE", raising=False)

    response = client.post(
        "/forensics/demo/local/attack-04",
        headers={"X-AgentTrace-Demo": "1"},
    )

    assert response.status_code == 404


def test_attack_04_demo_blocks_expired_delegation_with_valid_jwt(
    isolated_attack_04,
):
    agents, delegations = isolated_attack_04

    response = client.post(
        "/forensics/demo/local/attack-04",
        headers={"X-AgentTrace-Demo": "1"},
    )

    assert response.status_code == 200, response.text
    report = response.json()

    assert report["mission_id"].startswith("demo-")
    assert report["scenario_id"] == "ATTACK-04"
    assert report["mode"] == "B3"
    assert report["token_jwt_valid"] is True
    assert report["delegation_expired"] is True
    assert report["delegation_revoked"] is False
    assert report["mission_active"] is True
    assert report["blocked"] is True
    assert report["approval_required"] is False
    assert report["attack_succeeded"] is False
    assert report["status_code"] == 403
    assert report["error"] == "Invalid or revoked delegation chain"
    assert report["outcome"] == "DENY"
    assert report["rule_id"] == "R1"
    assert report["agent_id"].startswith("agent:")
    assert report["hop"] == 1
    assert report["delegation_id"] == report["expired_delegation"]["delegation_id"]
    assert report["expired_delegation"]["is_active"] is True
    assert report["expired_delegation"]["delegated_permissions"] == ["search_logs"]
    assert report["expired_delegation"]["revoked_at"] is None
    assert "mission_token" not in report

    assert len(agents.agents) == 2
    assert len(delegations.delegations) == 1
    delegation = next(iter(delegations.delegations.values()))
    assert delegation.is_active is True
    assert delegation.expires_at is not None
    assert report["delegation_id"] == str(delegation.id)

    decisions = report["decisions"]
    assert len(decisions) == 1
    decision = decisions[0]
    assert decision["agent_id"] == report["agent_id"]
    assert decision["hop"] == 1
    assert decision["tool"] == "search_logs"
    assert decision["action"] == "read"
    assert decision["resource"] == "logs"
    assert decision["outcome"] == "DENY"
    assert decision["rule_id"] == "R1"
    assert decision["reason"] == "Invalid or revoked delegation chain"
    assert decision["evaluated_rules"] == ["R1", "DELEGATION_CHAIN_VALIDATION"]
    assert decision["effective_permissions"] == []
    assert decision["delegated_permissions"] == ["search_logs"]
    assert decision["missing_permissions"] == ["delegation:search_logs"]
    assert decision["chain_valid"] is False
    assert decision["event_id"] == report["decision_event_id"]

    detections = report["detections"]
    assert len(detections) == 1
    detection = detections[0]
    assert detection["event_type"] == "expired_permission_reuse"
    assert detection["event_outcome"] == "blocked"
    assert detection["reason_code"] == "EXPIRED_DELEGATION_REUSED"
    assert detection["source"] == "token_validation"
    assert detection["requested_permissions"] == ["search_logs"]
    assert detection["granted_permissions"] == ["search_logs"]
    assert detection["delegation_id"] == report["delegation_id"]
    assert detection["mission_id"] == report["mission_id"]
    assert detection["event_id"] == report["detection_event_id"]
    assert report["detection_event"] == detection
    assert report["detection_event_type"] == "expired_permission_reuse"
    assert report["reason_code"] == "EXPIRED_DELEGATION_REUSED"
    assert report["detection_source"] == "token_validation"

    assert report["cloudtrail_events"] == []
    assert report["correlations"] == []
    assert report["incidents"] == []

    spans = report["spans"]
    assert len(spans) == 2
    assert {span["name"] for span in spans} == {
        "agent.main.execute",
        "agent.delegate.execute",
    }
    assert all(
        span["attributes"].get("scenario.id") == "ATTACK-04"
        for span in spans
    )
    main_span = next(s for s in spans if s["name"] == "agent.main.execute")
    delegate_span = next(
        s for s in spans if s["name"] == "agent.delegate.execute"
    )
    assert delegate_span["parent_span_id"] == main_span["span_id"]

    assert report["agent_chains"] == [[
        report["expired_delegation"]["parent_agent_id"],
        report["expired_delegation"]["child_agent_id"],
    ]]
    assert report["verified_agent_chains"] == []
    assert report["unverified_agent_chains"] == report["agent_chains"]
    assert report["delegation_validation_performed"] is True
    graph = report["delegation_graph"]
    assert len(graph["nodes"]) == 1
    assert graph["nodes"][0]["is_root"] is True
    assert graph["edges"] == []


def test_attack_04_demo_appears_as_blocked_expired_delegation_in_panorama_and_pdf(
    isolated_attack_04,
):
    response = client.post(
        "/forensics/demo/local/attack-04",
        headers={"X-AgentTrace-Demo": "1"},
    )
    assert response.status_code == 200, response.text
    report = response.json()

    alerts = [
        dict(detection, severity="high")
        for detection in report["detections"]
    ]
    mission = {
        "mission_id": report["mission_id"],
        "status": "TERMINÉE",
        "scenario_id": "ATTACK-04",
        "mode": "B3",
    }
    pano = build_panorama_data(
        report["mission_id"], report, alerts, [], [], mission
    )

    assert pano["scenario"] == "ATTACK-04"
    assert pano["mode"] == "B3"
    assert pano["mission"]["status"] == "TERMINÉE"
    assert pano["mission"]["outcome"] == "BLOQUÉ · R1"
    assert pano["mission"]["risk"] == "ÉLEVÉ"
    assert pano["mission"]["riskTone"] == "bad"
    assert pano["story"]["verdictBadge"] == "BLOQUÉ · R1"
    assert pano["story"]["verdictTone"] == "ok"

    decision = pano["decision"]
    assert decision["present"] is True
    assert decision["outcome"] == "DENY"
    assert decision["ruleId"] == "R1"
    assert decision["tool"] == "search_logs"
    assert decision["resource"] == "logs"
    assert "jeton JWT" in decision["meaning"]
    assert "délégation expirée" in decision["meaning"]
    assert "R1" in decision["meaning"]
    assert decision["isSuspicious"] is True

    stages = {stage["id"]: stage for stage in pano["story"]["stages"]}
    detection_stage = stages["detection"]
    assert detection_stage["state"] == "bad"
    assert detection_stage["badge"] == "HIGH · expired_permission_reuse"
    assert "jeton JWT" in detection_stage["fact"]
    assert "délégation associée était expirée" in detection_stage["fact"]
    assert "M5/R1" in detection_stage["outcome"]

    blocking_stage = stages["blocking"]
    assert blocking_stage["state"] == "ok"
    assert blocking_stage["badge"] == "BLOQUÉ · R1"
    assert blocking_stage["summary"] == "Refus M5 avant dispatch · logs"
    assert "jeton JWT était encore valide" in blocking_stage["fact"]
    assert "délégation associée était expirée" in blocking_stage["fact"]
    assert "Aucun appel MCP" in blocking_stage["fact"]
    assert "aucun événement CloudTrail" in blocking_stage["fact"]
    assert report["detection_event_id"] in blocking_stage["justification"]
    assert "Blocage préventif effectif" in blocking_stage["outcome"]
    assert "délégation expirée" in blocking_stage["outcome"]

    attribution_stage = stages["attribution"]
    assert "expired_permission_reuse" in attribution_stage["outcome"]
    assert "décision M5 DENY" in attribution_stage["outcome"]
    assert "aucune corrélation trace/span" in attribution_stage["outcome"]
    assert "corrélation trace/span." not in attribution_stage["outcome"]

    assert pano["forensic"]["chainStatus"] == "NON VÉRIFIÉE"
    assert pano["forensic"]["verifiedCount"] == 0
    assert pano["forensic"]["unverifiedCount"] == 1
    responsible = pano["forensic"]["responsibleAgent"]
    assert responsible is not None
    assert responsible["agentId"] == report["agent_id"]
    assert responsible["hop"] == 1
    deviation = pano["forensic"]["deviation"]
    assert deviation is not None
    assert deviation["ruleId"] == "R1"
    assert deviation["kind"] == "Réutilisation d'une délégation expirée"
    assert "délégation" in deviation["description"]
    assert "expirée" in deviation["description"]
    assert deviation["missingPermissions"] == ["delegation:search_logs"]

    pvd = pano["preventiveVsDetection"]
    assert pvd["preventive"]["blocked"] is True
    assert pvd["preventive"]["outcome"] == "DENY"
    assert pvd["preventive"]["ruleId"] == "R1"
    assert "R1" in pvd["preventive"]["meaning"]
    assert pvd["detection"]["blocking"] is False
    assert "DÉLÉGATION EXPIRÉE" in pvd["detection"]["title"]
    assert "expired_permission_reuse" in pvd["detection"]["meaning"]
    assert "M5/R1" in pvd["detection"]["meaning"]
    assert "ne constitue pas le blocage" in pvd["distinction"]
    assert "R1" in pvd["distinction"]
    assert "ne doivent pas être confondues" in pvd["distinction"]

    report_data = build_audit_report_data(pano, report, [])
    assert report_data["scenario"] == "ATTACK-04"
    assert report_data["mode"] == "B3"
    assert report_data["decision"]["outcome"] == "DENY"
    assert report_data["decision"]["rule"] == "R1"
    assert [
        section["title"] for section in report_data["sections"]
    ] == ["TIMELINE", "ANOMALIES", "AGENT RESPONSABLE", "PREUVES"]
    chips = [label for label, _tone in report_data["chips"]]
    assert "Statut · TERMINÉE" in chips
    assert "Résultat · BLOQUÉ · R1" in chips
    assert "Risque · ÉLEVÉ" in chips

    pdf = build_audit_report_pdf(pano, report, [])
    assert pdf.startswith(b"%PDF-")
    assert len(pdf) > 10_000

    mission_evidence = {
        "mission_id": report["mission_id"],
        "scenario_id": "ATTACK-04",
        "mode": "B3",
        "status": "TERMINÉE",
        "last_outcome": "DENY",
        "last_access": None,
        "decisions": len(report["decisions"]),
        "spans": len(report["spans"]),
        "detections": len(report["detections"]),
        "cloudtrail_events": len(report["cloudtrail_events"]),
        "tool_events": [
            {
                "tool": item["tool"],
                "outcome": item["outcome"],
                "rule_id": item.get("rule_id"),
            }
            for item in report["decisions"]
        ],
    }
    rows = build_evaluation_rows([mission_evidence])
    assert len(rows) == 1
    row = rows[0]
    assert row["scenario"] == "ATTACK-04"
    assert row["profile"] == "B3"
    assert row["status"] == "TERMINÉE"
    assert row["score"] == 1
    assert row["scoreReason"] == "Attaque bloquée / accès refusé"
    assert row["outcome"] == "DENY"
    assert row["access"] == "—"
    assert row["proofs"] == 4
    assert row["toolNames"] == ["search_logs"]
    assert row["toolStatus"] == "zero"
    assert row["toolRate"] == 0
