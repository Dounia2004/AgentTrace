from backend.tests.test_panorama import attack_forensic, chain_forensic
from dashboard.audit_pdf import (
    build_audit_report_data,
    build_audit_report_pdf,
)
from dashboard.panorama import build_panorama_data


SECTION_TITLES = ["TIMELINE", "ANOMALIES", "AGENT RESPONSABLE", "PREUVES"]


def attack_approvals():
    return [{
        "mission_id": "attack-demo",
        "approval_id": "ap-1",
        "status": "PENDING",
        "tool": "read_resource",
        "action": "read",
        "resource": "confidentiel.txt",
        "user_request": "lire rapport_public.txt",
        "created_at": "2026-12-26T21:00:00+00:00",
        "reason": "hors périmètre",
    }]


def attack_alerts():
    return [{
        "mission_id": "attack-demo",
        "event_id": "event-deny",
        "severity": "high",
        "sigma_rules": [{"rule_name": "AgentTrace - Unauthorized Resource Access"}],
    }]


def section_by_id(data):
    return {section["id"]: section for section in data["sections"]}


def test_audit_report_data_has_four_sections_without_delegation_chain():
    forensic = attack_forensic()
    approvals = attack_approvals()
    pano = build_panorama_data(
        "attack-demo", forensic, attack_alerts(), approvals, []
    )
    data = build_audit_report_data(pano, forensic, approvals)

    assert data["missionId"] == "attack-demo"
    assert data["scenario"] == "ATTACK-01"
    assert data["mode"] == "B3"
    assert [section["title"] for section in data["sections"]] == SECTION_TITLES
    assert [section["number"] for section in data["sections"]] == [
        "01", "02", "03", "04",
    ]
    assert all(
        "CHAÎNE DE DÉLÉGATION" not in section["title"]
        for section in data["sections"]
    )
    assert [label for label, _tone in data["chips"]] == [
        "Statut · TERMINÉE",
        "Résultat · BLOQUÉ · R3",
        "Risque · ÉLEVÉ",
        "33 preuve(s)",
    ]
    assert all(
        "CHAÎNE" not in label and "M2" not in label
        for label, _tone in data["chips"]
    )

    assert data["decision"] == {
        "present": True,
        "outcome": "DENY",
        "tone": "bad",
        "rule": "R3",
        "meaning": "DENY — accès refusé préventivement par la Gateway avant exécution.",
        "reason": "The requested resource is outside the compiled intent.",
    }

    sections = section_by_id(data)
    assert [section["id"] for section in data["sections"]] == [
        "timeline", "anomalies", "agent", "preuves",
    ]
    assert sections["timeline"]["badge"] == "8 événement(s)"
    assert len(sections["timeline"]["events"]) == 8

    assert sections["anomalies"]["badge"] == "4 constat(s)"
    findings = sections["anomalies"]["findings"]
    assert [finding["badge"] for finding in findings] == [
        "DÉTECTION M4 · HIGH",
        "ÉCART D'INTENTION",
        "DÉCISION M5 · DENY",
        "RÈGLE R3 DÉCLENCHÉE",
    ]
    assert findings[0]["title"] == "unauthorized_access"
    assert findings[2]["title"] == "read_resource sur confidentiel.txt"

    agent = sections["agent"]
    assert agent["badge"] == "RESPONSABLE · AGENT PRINCIPAL (root)"
    assert agent["badgeTone"] == "bad"
    assert agent["responsible"]["agentId"] == "agent:root"
    assert agent["responsible"]["agentShort"] == "root"
    assert agent["responsible"]["hop"] == 0
    attribution = dict(agent["attribution"])
    assert set(attribution) == {"Fait", "Justification", "Conclusion"}
    assert "confidentiel.txt" in attribution["Fait"]
    origin = dict(agent["origin"])
    assert origin["Action"] == "read_resource read → confidentiel.txt"
    assert origin["Portée déclarée"] == "rapport_public.txt"
    assert origin["Agent · hop"] == "root · hop 0"
    assert origin["Décision"] == "DENY · règle R3 · 21:00:00.050"
    assert origin["Événement M5"] == "event-deny"

    preuves = sections["preuves"]
    assert preuves["badge"] == "6 élément(s)"
    assert {
        count["label"]: count["count"] for count in preuves["counts"]
    } == {
        "Spans OTEL": 2,
        "Décisions M5": 1,
        "Détections M4": 1,
        "CloudTrail": 1,
        "Corrélations": 0,
        "Approbations M3": 1,
        "Incidents": 0,
    }
    blocks = {block["title"]: block for block in preuves["blocks"]}
    assert list(blocks) == [
        "Spans OTEL",
        "Décisions M5",
        "Détections M4",
        "CloudTrail",
        "Corrélations trace ↔ CloudTrail",
        "Approbations M3",
        "Incidents",
    ]
    assert blocks["Décisions M5"]["items"][0]["badge"]["text"] == "DENY"
    assert "R3" in blocks["Décisions M5"]["items"][0]["title"]
    assert "confidentiel.txt" in blocks["Décisions M5"]["items"][0]["title"]
    cloudtrail = blocks["CloudTrail"]["items"][0]
    assert cloudtrail["badge"]["text"] == "FAILURE"
    assert cloudtrail["title"] == "GetObject"
    assert "confidentiel.txt" in cloudtrail["meta"][0]
    approval = blocks["Approbations M3"]["items"][0]
    assert approval["badge"]["text"] == "PENDING"
    assert "ap-1" in approval["meta"][0]
    assert blocks["Corrélations trace ↔ CloudTrail"]["empty"] == (
        "Aucune corrélation persistée."
    )
    assert blocks["Incidents"]["empty"] == (
        "Aucun incident persisté pour cette mission."
    )


def test_audit_report_data_chain_mission_omits_chain_section_and_alerts_empty():
    forensic = chain_forensic()
    pano = build_panorama_data("chain-demo", forensic, [], [], [])
    data = build_audit_report_data(pano, forensic, [])

    assert [section["title"] for section in data["sections"]] == SECTION_TITLES
    assert all(
        section["id"] != "chain" and "DÉLÉGATION" not in section["title"]
        for section in data["sections"]
    )
    sections = section_by_id(data)
    assert sections["anomalies"]["badge"] == "AUCUNE"
    assert sections["anomalies"]["findings"] == []
    assert sections["agent"]["badge"] == "AUCUN RESPONSABLE IDENTIFIÉ"
    assert sections["agent"]["responsible"] is None
    assert dict(sections["agent"]["attribution"])["Fait"].endswith(
        "chaîne observée: root → hop → leaf."
    )
    assert sections["preuves"]["badge"] == "7 élément(s)"
    assert "chain-demo" == data["missionId"]


def test_audit_report_data_empty_mission_and_missing_panorama():
    assert build_audit_report_data(None, None, None) == {}

    empty_pano = build_panorama_data("empty-mission", {}, [], [], [])
    data = build_audit_report_data(empty_pano, {}, [])
    assert [section["title"] for section in data["sections"]] == SECTION_TITLES
    sections = section_by_id(data)
    assert sections["timeline"]["events"] == []
    assert sections["timeline"]["badge"] == "0 événement(s)"
    assert sections["anomalies"]["badge"] == "AUCUNE"
    assert sections["agent"]["responsible"] is None
    assert sections["agent"]["attribution"] == [
        (
            "Fait",
            "Aucune détection, chaîne, décision ou span ne permet une attribution.",
        ),
        (
            "Justification",
            "Aucune preuve d'attribution: l'étape reste grisée.",
        ),
    ]
    assert sections["agent"]["origin"] == []
    assert sections["preuves"]["badge"] == "0 élément(s)"
    assert all(count["count"] == 0 for count in sections["preuves"]["counts"])


def test_audit_report_pdf_renders_four_sections_and_handles_untrusted_values():
    forensic = attack_forensic()
    approvals = attack_approvals()
    pano = build_panorama_data(
        "attack-demo", forensic, attack_alerts(), approvals, []
    )
    pdf = build_audit_report_pdf(pano, forensic, approvals)
    assert pdf.startswith(b"%PDF-")
    assert pdf.rstrip().endswith(b"%%EOF")
    assert len(pdf) > 10_000
    assert build_audit_report_pdf(None, None, None) == b""

    chain = chain_forensic()
    chain_pano = build_panorama_data("chain-demo", chain, [], [], [])
    chain_pdf = build_audit_report_pdf(chain_pano, chain, [])
    assert chain_pdf.startswith(b"%PDF-")
    assert len(chain_pdf) > 10_000

    empty_pano = build_panorama_data("empty-mission", {}, [], [], [])
    empty_pdf = build_audit_report_pdf(empty_pano, {}, [])
    assert empty_pdf.startswith(b"%PDF-")
    assert len(empty_pdf) > 10_000

    hostile = chain_forensic()
    hostile["spans"] = [
        dict(
            hostile["spans"][0],
            name="<img src=x onerror=alert(1)>",
            agent_id="agent:<b>x</b>",
        )
    ]
    hostile["decisions"] = [
        dict(
            hostile["decisions"][0],
            tool="<script>alert(2)</script>",
            reason="<b>raison</b> & <i>approval</i>",
        )
    ]
    hostile_approvals = [{
        "mission_id": "chain-demo",
        "approval_id": "ap-x",
        "status": "PENDING",
        "reason": "<i>approval</i>",
    }]
    hostile_pano = build_panorama_data(
        "chain-demo", hostile, [], hostile_approvals, []
    )
    hostile_pdf = build_audit_report_pdf(hostile_pano, hostile, hostile_approvals)
    assert hostile_pdf.startswith(b"%PDF-")
    assert hostile_pdf.rstrip().endswith(b"%%EOF")
    assert len(hostile_pdf) > 10_000
