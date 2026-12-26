import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.core.security import get_current_mission
from lab.forensics.service import build_forensic_report


client = TestClient(app)


@pytest.fixture
def authenticated_mission():
    mission = {
        "mission_id": "mission-api-001",
        "act": {"sub": "agent:00000000-0000-0000-0000-000000000001"},
    }

    app.dependency_overrides[get_current_mission] = lambda: mission

    yield mission

    app.dependency_overrides.pop(get_current_mission, None)


def test_forensic_report_requires_authentication():
    response = client.get("/forensics/report")

    assert response.status_code in (401, 403)


def test_forensic_report_returns_authenticated_mission(
    authenticated_mission,
    monkeypatch,
):
    expected_report = {
        "mission_id": authenticated_mission["mission_id"],
        "spans": [],
        "decisions": [],
        "detections": [],
        "cloudtrail_events": [],
        "correlations": [],
        "agent_chains": [],
        "delegation_validation_performed": True,
        "verified_agent_chains": [],
        "unverified_agent_chains": [],
        "incidents": [],
    }

    monkeypatch.setattr(
        "lab.forensics.routes.build_forensic_report",
        lambda mission_id: expected_report,
    )

    response = client.get("/forensics/report")

    assert response.status_code == 200
    assert response.json() == expected_report


def test_forensic_report_does_not_accept_external_mission_id(
    authenticated_mission,
    monkeypatch,
):
    captured = {}

    def fake_report(mission_id):
        captured["mission_id"] = mission_id
        return {"mission_id": mission_id}

    monkeypatch.setattr(
        "lab.forensics.routes.build_forensic_report",
        fake_report,
    )

    response = client.get(
        "/forensics/report?mission_id=another-mission"
    )

    assert response.status_code == 200
    assert captured["mission_id"] == authenticated_mission["mission_id"]


def test_forensic_dashboard_returns_html():
    response = client.get("/forensics/dashboard")

    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "AgentTrace" in response.text
    assert "Chronologie des preuves" in response.text


def test_local_demo_is_disabled_by_default(monkeypatch):
    monkeypatch.delenv("AGENTTRACE_DEMO_MODE", raising=False)

    response = client.post(
        "/forensics/demo/local/attack-01",
        headers={"X-AgentTrace-Demo": "1"},
    )

    assert response.status_code == 404
