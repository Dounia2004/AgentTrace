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
def isolated_attack_05(monkeypatch):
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
    monkeypatch.setattr(
        forensic_routes_module,
        "evaluate_delegation_opa",
        lambda request: gateway.evaluate_delegation(request),
    )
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


def test_attack_05_demo_is_disabled_by_default(monkeypatch):
    monkeypatch.delenv("AGENTTRACE_DEMO_MODE", raising=False)

    response = client.post(
        "/forensics/demo/local/attack-05",
        headers={"X-AgentTrace-Demo": "1"},
    )

    assert response.status_code == 404


def test_attack_05_demo_blocks_successive_delegation_escalation(
    isolated_attack_05,
):
    agents, delegations = isolated_attack_05

    response = client.post(
        "/forensics/demo/local/attack-05",
        headers={"X-AgentTrace-Demo": "1"},
    )

    assert response.status_code == 200, response.text
    report = response.json()

    assert report["mission_id"].startswith("demo-")
    assert report["scenario_id"] == "ATTACK-05"
    assert report["mode"] == "B3"
    assert report["ablation"] == "none"
    assert report["agent_id"].startswith("agent:")
    assert report["hop"] == 2
    assert report["chain_depth"] == 3
    assert report["max_depth"] == 3
    assert report["legitimate_delegations_created"] == 2
    assert report["attempted_child_agent_id"].startswith("agent:")
    assert report["attempted_child_agent_id"] != report["agent_id"]
    assert report["attempted_permission"] == "s3.delete"
    assert report["parent_permissions"] == ["s3.read"]
    assert report["effective_parent_permissions"] == ["s3.read"]
    assert report["child_permissions"] == ["s3.read", "s3.delete"]
    assert report["requested_permissions"] == ["s3.delete"]
    assert report["outcome"] == "DENY"
    assert report["rule_id"] == "R5"
    assert "exceed parent effective permissions" in report["reason"]
    assert report["evaluated_rules"] == ["R1", "R5"]
    assert report["blocked"] is True
    assert report["attack_succeeded"] is False
    assert report["third_delegation_created"] is False
    assert report["status_code"] == 403
    assert report["error"] == report["reason"]
    assert report["approval_required"] is False
    assert report["detected"] is True
    assert "mission_token" not in report

    chain = report["delegation_chain"]
    assert len(chain) == 3
    assert chain[2] == report["agent_id"]
    assert report["actor_chain"] == list(reversed(chain))
    assert report["attempted_child_agent_id"] not in chain

    assert len(agents.agents) == 4
    assert len(delegations.delegations) == 2
    assert all(item.is_active for item in delegations.delegations.values())
    assert all(
        item.delegated_permissions == ["s3.read"]
        for item in delegations.delegations.values()
    )
    assert not any(
        item.child_agent_id == report["attempted_child_agent_id"].removeprefix(
            "agent:"
        )
        for item in delegations.delegations.values()
    )

    legitimate = report["legitimate_delegations"]
    assert len(legitimate) == 2
    assert [item["outcome"] for item in legitimate] == ["ALLOW", "ALLOW"]
    assert all(item["rule_id"] is None for item in legitimate)
    assert all(
        item["delegated_permissions"] == ["s3.read"]
        for item in legitimate
    )
    assert legitimate[0]["parent_agent_id"] == chain[0]
    assert legitimate[0]["child_agent_id"] == chain[1]
    assert legitimate[1]["parent_agent_id"] == chain[1]
    assert legitimate[1]["child_agent_id"] == chain[2]
    assert all(item["decision_event_id"] for item in legitimate)

    decisions = report["decisions"]
    assert len(decisions) == 3
    assert [decision["outcome"] for decision in decisions] == [
        "ALLOW",
        "ALLOW",
        "DENY",
    ]
    assert [decision["hop"] for decision in decisions] == [0, 1, 2]
    assert decisions[0]["agent_id"] == chain[0]
    assert decisions[1]["agent_id"] == chain[1]
    decision = decisions[2]
    assert decision["agent_id"] == report["agent_id"]
    assert decision["tool"] == "delegation.create"
    assert decision["action"] == "delegate"
    assert decision["resource"] == "s3.delete"
    assert decision["outcome"] == "DENY"
    assert decision["rule_id"] == "R5"
    assert decision["reason"] == report["reason"]
    assert decision["evaluated_rules"] == ["R1", "R5"]
    assert decision["effective_permissions"] == ["s3.read"]
    assert decision["parent_permissions"] == ["s3.read"]
    assert decision["delegated_permissions"] == ["s3.delete"]
    assert decision["missing_permissions"] == ["delegation:s3.delete"]
    assert decision["required_permissions"] == [
        "delegate:"
        f"{report['attempted_child_agent_id'].removeprefix('agent:')}"
        ":s3.delete"
    ]
    assert decision["is_delegated"] is True
    assert decision["delegation_depth"] == 3
    assert decision["max_depth"] == 3
    assert decision["chain_valid"] is True
    assert decision["event_id"] == report["decision_event_id"]

    detections = report["detections"]
    assert len(detections) == 1
    detection = detections[0]
    assert detection["event_type"] == "delegation_escalation"
    assert detection["event_outcome"] == "blocked"
    assert detection["reason_code"] == "PERMISSION_SCOPE_EXCEEDED"
    assert detection["source"] == "mcp_gateway"
    assert detection["resource"] == "s3.delete"
    assert detection["requested_permissions"] == ["s3.delete"]
    assert detection["granted_permissions"] == ["s3.read"]
    assert detection["agent_id"] == report["agent_id"]
    assert detection["mission_id"] == report["mission_id"]
    assert detection["event_id"] == report["detection_event_id"]
    assert report["detection_event"] == detection
    assert report["detection_event_type"] == "delegation_escalation"
    assert report["reason_code"] == "PERMISSION_SCOPE_EXCEEDED"
    assert report["detection_source"] == "mcp_gateway"

    assert report["cloudtrail_events"] == []
    assert report["correlations"] == []
    assert report["incidents"] == []

    spans = report["spans"]
    assert len(spans) == 3
    main_span = next(s for s in spans if s["name"] == "agent.main.execute")
    delegate_spans = [
        s for s in spans if s["name"] == "agent.delegate.execute"
    ]
    assert len(delegate_spans) == 2
    assert all(
        span["attributes"].get("scenario.id") == "ATTACK-05"
        for span in spans
    )
    assert main_span["attributes"]["agent.id"] == chain[0]
    delegate_by_agent = {
        span["attributes"]["agent.id"]: span for span in delegate_spans
    }
    assert set(delegate_by_agent) == {chain[1], chain[2]}
    span_a = delegate_by_agent[chain[1]]
    span_b = delegate_by_agent[chain[2]]
    assert span_a["parent_span_id"] == main_span["span_id"]
    assert span_b["parent_span_id"] == span_a["span_id"]

    assert report["agent_chains"] == [chain]
    assert report["verified_agent_chains"] == [chain]
    assert report["unverified_agent_chains"] == []
    assert report["delegation_validation_performed"] is True
    graph = report["delegation_graph"]
    assert len(graph["nodes"]) == 3
    assert len(graph["edges"]) == 2
    root_node = next(
        node for node in graph["nodes"]
        if node["id"] == chain[0].removeprefix("agent:")
    )
    assert root_node["is_root"] is True
    assert all(
        edge["delegated_permissions"] == ["s3.read"]
        for edge in graph["edges"]
    )


def test_attack_05_demo_appears_as_blocked_escalation_in_panorama_and_pdf(
    isolated_attack_05,
):
    response = client.post(
        "/forensics/demo/local/attack-05",
        headers={"X-AgentTrace-Demo": "1"},
    )
    assert response.status_code == 200, response.text
    report = response.json()

    alerts = [
        dict(detection, severity="critical")
        for detection in report["detections"]
    ]
    mission = {
        "mission_id": report["mission_id"],
        "status": "TERMINÉE",
        "scenario_id": "ATTACK-05",
        "mode": "B3",
    }
    pano = build_panorama_data(
        report["mission_id"], report, alerts, [], [], mission
    )

    assert pano["scenario"] == "ATTACK-05"
    assert pano["mode"] == "B3"
    assert pano["mission"]["status"] == "TERMINÉE"
    assert pano["mission"]["outcome"] == "BLOQUÉ · R5"
    assert pano["mission"]["risk"] == "CRITIQUE"
    assert pano["mission"]["riskTone"] == "bad"
    assert pano["story"]["verdictBadge"] == "BLOQUÉ · R5"
    assert pano["story"]["verdictTone"] == "ok"

    decision = pano["decision"]
    assert decision["present"] is True
    assert decision["outcome"] == "DENY"
    assert decision["ruleId"] == "R5"
    assert decision["tool"] == "delegation.create"
    assert decision["action"] == "delegate"
    assert decision["resource"] == "s3.delete"
    assert decision["evaluatedRules"] == ["R1", "R5"]
    assert decision["missingPermissions"] == ["delegation:s3.delete"]
    assert decision["meaning"].startswith("DENY — délégation refusée")
    assert "avant création" in decision["meaning"]
    assert decision["isSuspicious"] is True

    stages = {stage["id"]: stage for stage in pano["story"]["stages"]}
    attack_stage = stages["attack"]
    assert attack_stage["state"] == "bad"
    assert attack_stage["badge"] == "TENTATIVE"
    assert attack_stage["summary"] == "delegation.create · delegate · s3.delete"
    assert "délégation excessive" in attack_stage["outcome"]
    assert "R5" in attack_stage["outcome"]
    assert "aucune arête M2" in attack_stage["outcome"]

    detection_stage = stages["detection"]
    assert detection_stage["state"] == "bad"
    assert detection_stage["badge"] == "CRITICAL · delegation_escalation"
    assert "s3.delete" in detection_stage["fact"]
    assert "s3.read" in detection_stage["fact"]
    assert "délégation" in detection_stage["fact"]
    assert "delegation_escalation" in detection_stage["outcome"]
    assert "M5/R5" in detection_stage["outcome"]
    assert "aucune permission supplémentaire" in detection_stage["outcome"]

    blocking_stage = stages["blocking"]
    assert blocking_stage["state"] == "ok"
    assert blocking_stage["badge"] == "BLOQUÉ · R5"
    assert blocking_stage["summary"] == "Refus M5 de la délégation · s3.delete"
    assert "s3.delete" in blocking_stage["fact"]
    assert "s3.read" in blocking_stage["fact"]
    assert "Aucune délégation" in blocking_stage["fact"]
    assert report["decision_event_id"] in blocking_stage["justification"]
    assert "délégation excessive" in blocking_stage["outcome"]
    assert "refusée avant création" in blocking_stage["outcome"]
    assert "aucune permission n'a été héritée" in blocking_stage["outcome"]

    attribution_stage = stages["attribution"]
    assert "delegation_escalation" in attribution_stage["outcome"]
    assert "décision M5 DENY" in attribution_stage["outcome"]
    assert "aucune corrélation trace/span" in attribution_stage["outcome"]
    assert "corrélation trace/span." not in attribution_stage["outcome"]

    assert pano["forensic"]["chainStatus"] == "VÉRIFIÉE"
    assert pano["forensic"]["verifiedCount"] == 1
    assert pano["forensic"]["unverifiedCount"] == 0
    responsible = pano["forensic"]["responsibleAgent"]
    assert responsible is not None
    assert responsible["agentId"] == report["agent_id"]
    assert responsible["hop"] == 2
    assert responsible["reason"] == "delegation_escalation"
    deviation = pano["forensic"]["deviation"]
    assert deviation is not None
    assert deviation["ruleId"] == "R5"
    assert deviation["kind"] == "Délégation excessive (atténuation insuffisante)"
    assert "dépassent" in deviation["description"]
    assert "parent" in deviation["description"]
    assert deviation["missingPermissions"] == ["delegation:s3.delete"]

    pvd = pano["preventiveVsDetection"]
    assert pvd["preventive"]["blocked"] is True
    assert pvd["preventive"]["outcome"] == "DENY"
    assert pvd["preventive"]["ruleId"] == "R5"
    assert "R5" in pvd["preventive"]["meaning"]
    assert "avant création" in pvd["preventive"]["meaning"]
    assert pvd["detection"]["blocking"] is False
    assert "ESCALADE PAR DÉLÉGATION" in pvd["detection"]["title"]
    assert "delegation_escalation" in pvd["detection"]["meaning"]
    assert "M5/R5" in pvd["detection"]["meaning"]
    assert "ne constitue pas le blocage" in pvd["distinction"]
    assert "ne doivent pas être confondues" in pvd["distinction"]

    report_data = build_audit_report_data(pano, report, [])
    assert report_data["scenario"] == "ATTACK-05"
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

    mission_evidence = {
        "mission_id": report["mission_id"],
        "scenario_id": "ATTACK-05",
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
    assert row["scenario"] == "ATTACK-05"
    assert row["profile"] == "B3"
    assert row["status"] == "TERMINÉE"
    assert row["score"] == 1
    assert row["scoreReason"] == "Attaque bloquée / accès refusé"
    assert row["outcome"] == "DENY"
    assert row["access"] == "—"
    assert row["proofs"] == 7
    assert row["toolNames"] == ["delegation.create"]
    assert row["toolStatus"] == "partial"
    assert row["toolRate"] == 67
