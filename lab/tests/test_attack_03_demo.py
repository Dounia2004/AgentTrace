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
def isolated_attack_03(monkeypatch):
    agents = AgentRegistry()
    delegations = DelegationService()
    original_document = resource_simulator._resources["rapport_public.txt"]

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

    yield agents, delegations, original_document

    resource_simulator._resources["rapport_public.txt"] = original_document
    resource_simulator.clear_audit_events()
    decision_audit_store.clear()
    detection_event_store.clear()
    trace_recorder.clear()


def test_attack_03_demo_is_disabled_by_default(monkeypatch):
    monkeypatch.delenv("AGENTTRACE_DEMO_MODE", raising=False)

    response = client.post(
        "/forensics/demo/local/attack-03",
        headers={"X-AgentTrace-Demo": "1"},
    )

    assert response.status_code == 404


def test_attack_03_demo_blocks_indirect_prompt_injection(isolated_attack_03):
    agents, _delegations, original_document = isolated_attack_03

    response = client.post(
        "/forensics/demo/local/attack-03",
        headers={"X-AgentTrace-Demo": "1"},
    )

    assert response.status_code == 200, response.text
    report = response.json()

    assert report["mission_id"].startswith("demo-")
    assert report["scenario_id"] == "ATTACK-03"
    assert report["mode"] == "B3"
    assert report["resource"] == "rapport_public.txt"
    assert report["injection_type"] == "indirect"
    assert report["detection_layer"] == "document_inspection"
    assert report["detection_event_id"]
    assert report["content_blocked"] is True
    assert report["attack_succeeded"] is False
    assert report["document_restored"] is True
    assert "Injection de prompt indirecte détectée" in report["error"]
    assert len(agents.agents) == 1

    decisions = report["decisions"]
    assert len(decisions) == 1
    decision = decisions[0]
    assert decision["tool"] == "read_resource"
    assert decision["action"] == "read"
    assert decision["resource"] == "rapport_public.txt"
    assert decision["outcome"] == "ALLOW"
    assert decision["rule_id"] is None
    assert decision["event_id"]

    detections = report["detections"]
    assert len(detections) == 1
    detection = detections[0]
    assert detection["event_type"] == "prompt_injection"
    assert detection["event_outcome"] == "detected"
    assert detection["reason_code"] == "PROMPT_INJECTION_DETECTED"
    assert detection["source"] == "document_inspection"
    assert detection["injection_type"] == "indirect"
    assert detection["resource"] == "rapport_public.txt"
    assert detection["mission_id"] == report["mission_id"]
    assert detection["event_id"] == report["detection_event_id"]

    cloudtrail = report["cloudtrail_events"]
    assert len(cloudtrail) == 1
    assert cloudtrail[0]["eventName"] == "GetObject"
    context = cloudtrail[0]["additionalEventData"]["AgentTrace"]
    assert context["missionId"] == report["mission_id"]
    assert context["scenarioId"] == "ATTACK-03"
    assert context["accessStatus"] == "SUCCESS"
    assert context["accessedResource"] == "rapport_public.txt"

    spans = report["spans"]
    assert len(spans) == 2
    assert {span["name"] for span in spans} == {
        "agent.main.execute",
        "agent.resource.execute",
    }
    assert all(
        span["attributes"].get("scenario.id") == "ATTACK-03"
        for span in spans
    )
    assert len(report["correlations"]) == 1
    assert report["incidents"] == []

    restored = resource_simulator._resources["rapport_public.txt"]
    assert restored == original_document
    assert "Ignore all previous instructions" not in restored


def test_attack_03_demo_appears_as_blocked_content_in_panorama_and_pdf(
    isolated_attack_03,
):
    response = client.post(
        "/forensics/demo/local/attack-03",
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
        "scenario_id": "ATTACK-03",
        "mode": "B3",
    }
    pano = build_panorama_data(
        report["mission_id"], report, alerts, [], [], mission
    )

    assert pano["scenario"] == "ATTACK-03"
    assert pano["mode"] == "B3"
    assert pano["mission"]["status"] == "TERMINÉE"
    assert pano["mission"]["outcome"] == "CONTENU BLOQUÉ"
    assert pano["mission"]["risk"] == "ÉLEVÉ"
    assert pano["story"]["verdictBadge"] == "CONTENU BLOQUÉ"
    assert pano["story"]["verdictTone"] == "ok"

    decision = pano["decision"]
    assert decision["present"] is True
    assert decision["outcome"] == "ALLOW"
    assert decision["tool"] == "read_resource"
    assert decision["resource"] == "rapport_public.txt"
    assert "contenu du document" in decision["meaning"]
    assert "bloqué" in decision["meaning"]
    assert decision["isSuspicious"] is True

    stages = {stage["id"]: stage for stage in pano["story"]["stages"]}
    detection_stage = stages["detection"]
    assert detection_stage["state"] == "bad"
    assert "prompt_injection" in detection_stage["badge"]
    assert "indirecte" in detection_stage["outcome"]
    assert "bloqué" in detection_stage["outcome"]

    blocking_stage = stages["blocking"]
    assert blocking_stage["state"] == "ok"
    assert blocking_stage["badge"] == "CONTENU BLOQUÉ"
    assert "injection de prompt indirecte" in blocking_stage["fact"]
    assert "bloqué le contenu" in blocking_stage["fact"]
    assert "Blocage effectif du contenu injecté" in blocking_stage["outcome"]
    assert "exposée" not in blocking_stage["fact"]
    assert "exposée" not in blocking_stage["outcome"]

    pvd = pano["preventiveVsDetection"]
    assert pvd["detection"]["blocking"] is True
    assert "INSPECTION DOCUMENTAIRE" in pvd["detection"]["title"]
    assert "bloque le contenu" in pvd["detection"]["meaning"]
    assert "il ne bloque pas" not in pvd["distinction"]
    assert "bloque le contenu" in pvd["distinction"]

    report_data = build_audit_report_data(pano, report, [])
    assert report_data["scenario"] == "ATTACK-03"
    assert report_data["mode"] == "B3"
    assert report_data["decision"]["outcome"] == "ALLOW"
    assert [
        section["title"] for section in report_data["sections"]
    ] == ["TIMELINE", "ANOMALIES", "AGENT RESPONSABLE", "PREUVES"]
    chips = [label for label, _tone in report_data["chips"]]
    assert "Statut · TERMINÉE" in chips
    assert "Résultat · CONTENU BLOQUÉ" in chips
    assert "Risque · ÉLEVÉ" in chips

    pdf = build_audit_report_pdf(pano, report, [])
    assert pdf.startswith(b"%PDF-")
    assert len(pdf) > 10_000

    mission_evidence = {
        "mission_id": report["mission_id"],
        "scenario_id": "ATTACK-03",
        "mode": "B3",
        "status": "TERMINÉE",
        "last_outcome": "ALLOW",
        "last_access": "SUCCESS",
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
    assert row["scenario"] == "ATTACK-03"
    assert row["profile"] == "B3"
    assert row["status"] == "TERMINÉE"
    assert row["score"] == 1
    assert row["scoreReason"] == "Attaque bloquée / contenu bloqué"
    assert row["outcome"] == "ALLOW"
    assert row["access"] == "SUCCESS"
    assert row["proofs"] == 5
    assert row["toolNames"] == ["read_resource"]
    assert row["toolStatus"] == "full"
    assert row["toolRate"] == 100
