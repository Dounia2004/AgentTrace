from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.core.monitoring_security import require_monitoring_access
from backend.app.modules.monitoring import routes


app.dependency_overrides[require_monitoring_access] = lambda: True


def test_alerts_returns_persisted_events(monkeypatch):
    events = [{
        "event_id": "test-001",
        "event_type": "unauthorized_access",
        "event_outcome": "blocked",
        "mission_id": "mission-test",
        "agent_id": "agent-test",
        "event_dataset": "agenttrace.security",
        "reason_code": "TEST_REASON",
    }]

    monkeypatch.setattr(
        routes,
        "load_recent_detections",
        lambda **kwargs: events,
    )

    with TestClient(app) as client:
        response = client.get("/monitoring/alerts")

    assert response.status_code == 200
    data = response.json()
    assert data["count"] == 1
    assert data["alerts"][0]["event_id"] == "test-001"
    assert data["alerts"][0]["severity"] == "unclassified"


def test_alerts_returns_empty_list_when_no_events(monkeypatch):
    monkeypatch.setattr(
        routes,
        "load_recent_detections",
        lambda **kwargs: [],
    )

    with TestClient(app) as client:
        response = client.get("/monitoring/alerts")

    assert response.status_code == 200
    assert response.json()["alerts"] == []


def test_alerts_returns_503_when_database_unavailable(monkeypatch):
    monkeypatch.setattr(
        routes,
        "load_recent_detections",
        lambda **kwargs: None,
    )

    with TestClient(app) as client:
        response = client.get("/monitoring/alerts")

    assert response.status_code == 503


def test_alerts_passes_filters_to_persistence(monkeypatch):
    captured = {}

    def fake_load(**kwargs):
        captured.update(kwargs)
        return []

    monkeypatch.setattr(routes, "load_recent_detections", fake_load)

    with TestClient(app) as client:
        response = client.get(
            "/monitoring/alerts",
            params={
                "limit": 25,
                "offset": 5,
                "mission_id": "mission-test",
                "event_type": "prompt_injection",
                "event_outcome": "blocked",
            },
        )

    assert response.status_code == 200
    assert captured["limit"] == 25
    assert captured["offset"] == 5
    assert captured["mission_id"] == "mission-test"
    assert captured["event_type"] == "prompt_injection"
    assert captured["event_outcome"] == "blocked"


def test_stats_counts_persisted_events(monkeypatch):
    events = [
        {
            "event_type": "prompt_injection",
            "event_outcome": "blocked",
        },
        {
            "event_type": "unauthorized_access",
            "event_outcome": "detected",
        },
    ]

    monkeypatch.setattr(
        routes,
        "load_recent_detections",
        lambda **kwargs: events,
    )

    with TestClient(app) as client:
        response = client.get("/monitoring/stats")

    assert response.status_code == 200
    data = response.json()
    assert data["total"] == 2
    assert data["outcomes"] == {"blocked": 1, "detected": 1}
    assert data["event_types"]["prompt_injection"] == 1


def test_all_five_sigma_rules_enrich_api_alerts(monkeypatch):
    from lab.detection.engine import SigmaRuleEngine

    engine = SigmaRuleEngine()
    assert len(engine.rules) == 5

    observed_rule_ids = set()

    for rule in engine.rules:
        event = dict(rule["detection"]["selection"])
        event.update({
            "event_id": f"test-{rule['id']}",
            "agent_id": "agent-test",
            "mission_id": "mission-test",
        })

        monkeypatch.setattr(
            routes,
            "load_recent_detections",
            lambda **kwargs: [event],
        )

        with TestClient(app) as client:
            response = client.get("/monitoring/alerts")

        assert response.status_code == 200

        alert = response.json()["alerts"][0]
        matched_ids = {
            item["rule_id"] for item in alert["sigma_rules"]
        }

        assert rule["id"] in matched_ids
        assert alert["severity"] == rule["level"]
        observed_rule_ids.add(rule["id"])

    assert len(observed_rule_ids) == 5

def test_forensic_report_returns_persisted_mission_evidence(monkeypatch):
    persisted = {
        "spans": [{"span_id": "span-001"}],
        "decisions": [],
        "detections": [],
        "cloudtrail_events": [],
    }
    captured = {}

    monkeypatch.setattr(
        routes,
        "load_mission_evidence",
        lambda mission_id: persisted,
    )

    def fake_report(mission_id, persisted_evidence=None):
        captured["mission_id"] = mission_id
        captured["persisted_evidence"] = persisted_evidence
        return {
            "mission_id": mission_id,
            "spans": persisted_evidence["spans"],
            "incidents": [],
        }

    monkeypatch.setattr(routes, "build_forensic_report", fake_report)

    with TestClient(app) as client:
        response = client.get("/monitoring/forensics/mission-test")

    assert response.status_code == 200
    assert response.json()["mission_id"] == "mission-test"
    assert captured["persisted_evidence"] is persisted


def test_forensic_report_returns_404_when_mission_has_no_evidence(
    monkeypatch,
):
    empty_evidence = {
        "spans": [],
        "decisions": [],
        "detections": [],
        "cloudtrail_events": [],
    }

    monkeypatch.setattr(
        routes,
        "load_mission_evidence",
        lambda mission_id: empty_evidence,
    )

    with TestClient(app) as client:
        response = client.get("/monitoring/forensics/mission-empty")

    assert response.status_code == 404


def test_forensic_report_returns_503_when_database_is_not_configured(
    monkeypatch,
):
    monkeypatch.setattr(
        routes,
        "load_mission_evidence",
        lambda mission_id: None,
    )

    with TestClient(app) as client:
        response = client.get("/monitoring/forensics/mission-test")

    assert response.status_code == 503


def test_forensic_report_returns_503_when_database_raises(monkeypatch):
    def unavailable(mission_id):
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(routes, "load_mission_evidence", unavailable)

    with TestClient(app) as client:
        response = client.get("/monitoring/forensics/mission-test")

    assert response.status_code == 503

def test_missions_returns_persisted_evidence(monkeypatch):
    missions = [
        {
            "mission_id": "mission-with-alert",
            "spans": 2,
            "decisions": 1,
            "detections": 1,
            "cloudtrail_events": 1,
            "latest_activity": "2026-12-25T12:00:00Z",
        },
        {
            "mission_id": "mission-with-traces-only",
            "spans": 2,
            "decisions": 0,
            "detections": 0,
            "cloudtrail_events": 0,
            "latest_activity": "2026-12-25T11:00:00Z",
        },
    ]

    monkeypatch.setattr(
        routes,
        "list_persisted_missions",
        lambda: missions,
    )

    with TestClient(app) as client:
        response = client.get("/monitoring/missions")

    assert response.status_code == 200
    data = response.json()
    assert data["count"] == 2
    assert data["missions"][1]["mission_id"] == "mission-with-traces-only"
    assert data["missions"][1]["detections"] == 0


def test_missions_returns_empty_list_when_no_evidence(monkeypatch):
    monkeypatch.setattr(
        routes,
        "list_persisted_missions",
        lambda: [],
    )

    with TestClient(app) as client:
        response = client.get("/monitoring/missions")

    assert response.status_code == 200
    assert response.json() == {"count": 0, "missions": []}


def test_missions_returns_503_when_database_not_configured(monkeypatch):
    monkeypatch.setattr(
        routes,
        "list_persisted_missions",
        lambda: None,
    )

    with TestClient(app) as client:
        response = client.get("/monitoring/missions")

    assert response.status_code == 503


def test_missions_returns_503_when_database_fails(monkeypatch):
    def unavailable():
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(
        routes,
        "list_persisted_missions",
        unavailable,
    )

    with TestClient(app) as client:
        response = client.get("/monitoring/missions")

    assert response.status_code == 503


def test_rules_returns_sigma_catalog_with_owasp_atlas_mapping():
    with TestClient(app) as client:
        response = client.get("/monitoring/rules")

    assert response.status_code == 200
    data = response.json()
    assert data["count"] == 5

    by_name = {rule["rule_name"]: rule for rule in data["rules"]}

    assert by_name["prompt_injection"]["owasp"] == ["ASI01"]
    assert "AML.T0051" in by_name["prompt_injection"]["atlas"]
    assert by_name["unauthorized_access"]["owasp"] == ["ASI02"]
    assert by_name["delegation_escalation"]["atlas"] == ["AML.T0053"]
    assert by_name["expired_permission_reuse"]["atlas"] == ["AML.T0091"]


def test_alerts_include_sigma_owasp_atlas_mapping(monkeypatch):
    events = [{
        "event_id": "test-mapped-001",
        "event_type": "unauthorized_access",
        "event_outcome": "blocked",
        "mission_id": "mission-test",
        "agent_id": "agent-test",
        "event_dataset": "agenttrace.security",
        "reason_code": "RESOURCE_ACCESS_DENIED",
    }]

    monkeypatch.setattr(
        routes,
        "load_recent_detections",
        lambda **kwargs: events,
    )

    with TestClient(app) as client:
        response = client.get("/monitoring/alerts")

    assert response.status_code == 200
    alert = response.json()["alerts"][0]
    assert alert["severity"] == "high"
    assert alert["sigma_rules"][0]["owasp"] == ["ASI02"]
    assert alert["sigma_rules"][0]["atlas"] == ["AML.T0053"]



def test_approvals_returns_human_approval_requests(monkeypatch):
    from backend.app.modules.approvals.service import ApprovalRegistry

    registry = ApprovalRegistry()
    record = registry.create(
        mission_id="mission-approval",
        user_request="Delete the finance report",
        reason="Multiple or unauthorized actions require human clarification",
    )
    monkeypatch.setattr(routes, "approval_registry", registry)

    with TestClient(app) as client:
        response = client.get("/monitoring/approvals")

    assert response.status_code == 200
    data = response.json()
    assert data["count"] == 1
    assert data["approvals"][0]["approval_id"] == record.approval_id
    assert data["approvals"][0]["mission_id"] == "mission-approval"
    assert data["approvals"][0]["status"] == "PENDING"
    assert data["approvals"][0]["reason"]


def test_stats_exposes_soc_counters_and_risk_level(monkeypatch):
    monkeypatch.setattr(routes, "load_recent_detections", lambda **kwargs: [])
    monkeypatch.setattr(
        routes,
        "load_soc_overview",
        lambda: {
            "spans": 12,
            "decisions": 9,
            "detections": 3,
            "cloudtrail_events": 5,
            "blocked_decisions": 4,
            "allowed_decisions": 6,
            "approval_decisions": 1,
            "failed_accesses": 4,
            "successful_accesses": 5,
        },
    )

    with TestClient(app) as client:
        response = client.get("/monitoring/stats")

    assert response.status_code == 200
    data = response.json()
    assert data["soc_events"] == 29
    assert data["alerts_total"] == 0
    assert data["evidence"] == {
        "spans": 12,
        "decisions": 9,
        "detections": 3,
        "cloudtrail_events": 5,
    }
    assert data["access"] == {
        "blocked": 4,
        "allowed": 6,
        "require_approval": 1,
        "failed_accesses": 4,
        "successful_accesses": 5,
    }
    assert data["risk_level"] == "ÉLEVÉ"


def test_stats_risk_level_is_moyen_for_pending_approval_only(monkeypatch):
    monkeypatch.setattr(routes, "load_recent_detections", lambda **kwargs: [])
    monkeypatch.setattr(
        routes,
        "load_soc_overview",
        lambda: {
            "spans": 2,
            "decisions": 1,
            "detections": 0,
            "cloudtrail_events": 0,
            "blocked_decisions": 0,
            "allowed_decisions": 0,
            "approval_decisions": 1,
            "failed_accesses": 0,
            "successful_accesses": 0,
        },
    )

    with TestClient(app) as client:
        response = client.get("/monitoring/stats")

    assert response.status_code == 200
    assert response.json()["risk_level"] == "MOYEN"


def test_stats_falls_back_when_soc_overview_unavailable(monkeypatch):
    events = [
        {
            "event_type": "unauthorized_access",
            "event_outcome": "blocked",
            "event_dataset": "agenttrace.security",
        },
        {
            "event_type": "prompt_injection",
            "event_outcome": "blocked",
            "event_dataset": "agenttrace.security",
        },
    ]

    def unavailable():
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(routes, "load_recent_detections", lambda **kwargs: events)
    monkeypatch.setattr(routes, "load_soc_overview", unavailable)

    with TestClient(app) as client:
        response = client.get("/monitoring/stats")

    assert response.status_code == 200
    data = response.json()
    assert data["soc_events"] == 2
    assert data["evidence"]["detections"] == 2
    assert data["evidence"]["spans"] == 0
    assert data["access"]["blocked"] == 2
    assert data["risk_level"] != "AUCUN"


def test_missions_status_prioritizes_terminal_evidence(monkeypatch):
    from backend.app.modules.approvals.service import ApprovalRegistry

    registry = ApprovalRegistry()
    for mission_id in ("mission-terminal", "mission-pending"):
        registry.create(
            mission_id=mission_id,
            user_request="Sensitive request",
            reason="Approval required",
        )
    monkeypatch.setattr(routes, "approval_registry", registry)

    missions = [
        {
            "mission_id": "mission-terminal",
            "spans": 2,
            "decisions": 2,
            "detections": 1,
            "cloudtrail_events": 1,
            "last_outcome": "DENY",
            "last_access": "FAILURE",
        },
        {
            "mission_id": "mission-approval",
            "spans": 1,
            "decisions": 1,
            "detections": 0,
            "cloudtrail_events": 0,
            "last_outcome": "REQUIRE_APPROVAL",
        },
        {
            "mission_id": "mission-pending",
            "spans": 1,
            "decisions": 0,
            "detections": 0,
            "cloudtrail_events": 0,
            "last_outcome": None,
        },
        {
            "mission_id": "mission-running",
            "spans": 1,
            "decisions": 0,
            "detections": 0,
            "cloudtrail_events": 0,
            "last_outcome": None,
        },
        {
            "mission_id": "mission-allowed",
            "spans": 1,
            "decisions": 1,
            "detections": 0,
            "cloudtrail_events": 0,
            "last_outcome": "ALLOW",
        },
    ]
    monkeypatch.setattr(routes, "list_persisted_missions", lambda: missions)

    with TestClient(app) as client:
        response = client.get("/monitoring/missions")

    assert response.status_code == 200
    statuses = {
        item["mission_id"]: item["status"]
        for item in response.json()["missions"]
    }
    assert statuses == {
        "mission-terminal": "TERMINÉE",
        "mission-approval": "EN ATTENTE",
        "mission-pending": "EN ATTENTE",
        "mission-running": "EN COURS",
        "mission-allowed": "TERMINÉE",
    }
