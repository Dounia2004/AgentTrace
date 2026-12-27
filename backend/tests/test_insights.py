import csv
import io
from datetime import date

from backend.tests.test_panorama import attack_forensic, chain_forensic
from dashboard.insights import (
    COLUMNS_ALL,
    COLUMNS_ESSENTIAL,
    DENSITY_COMFORT,
    MISSION_ALL,
    SCORE_ALL,
    SCORE_FAIL,
    SCORE_PASS,
    STATUS_ALL,
    STATUS_FULL,
    STATUS_NONE,
    STATUS_PARTIAL,
    STATUS_ZERO,
    TOOL_ALL,
    TOOL_NONE,
    build_agent_trace_graph,
    build_audit_report_html,
    build_evaluation_csv,
    build_evaluation_rows,
    build_evaluations_table_html,
    build_key_stats_html,
    build_performance_html,
    build_performance_overview,
    build_trace_graph_html,
    filter_evaluation_rows,
)
from dashboard.panorama import build_panorama_data
from dashboard.soc_model import (
    agents_inventory,
    forensic_sections,
    normalize_timeline,
)


def mission(
    mission_id,
    *,
    scenario="ATTACK-01",
    mode="B3",
    latest="2026-12-27T10:00:00+00:00",
    spans=1,
    decisions=1,
    detections=0,
    cloudtrail=0,
    last_outcome="DENY",
    last_access="FAILURE",
    tool_events=None,
):
    return {
        "mission_id": mission_id,
        "scenario_id": scenario,
        "mode": mode,
        "latest_activity": latest,
        "first_activity": latest,
        "spans": spans,
        "decisions": decisions,
        "detections": detections,
        "cloudtrail_events": cloudtrail,
        "last_outcome": last_outcome,
        "last_access": last_access,
        "status": "TERMINÉE",
        "tool_events": tool_events or [],
    }


def sample_missions():
    return [
        mission(
            "attack-blocked",
            latest="2026-12-27T10:00:00+00:00",
            spans=2,
            decisions=1,
            detections=1,
            cloudtrail=1,
            last_outcome="DENY",
            last_access="FAILURE",
            tool_events=[{
                "tool": "read_resource",
                "outcome": "DENY",
                "rule_id": "R3",
            }],
        ),
        mission(
            "attack-impact",
            mode="B0",
            latest="2026-12-26T09:00:00+00:00",
            spans=1,
            decisions=1,
            detections=0,
            cloudtrail=1,
            last_outcome="ALLOW",
            last_access="SUCCESS",
            tool_events=[{
                "tool": "read_resource",
                "outcome": "ALLOW",
                "rule_id": None,
            }],
        ),
        mission(
            "legit-chain",
            scenario="M2-DELEGATION-CHAIN",
            mode="B3",
            latest="2026-12-25T08:00:00+00:00",
            spans=3,
            decisions=3,
            detections=0,
            cloudtrail=1,
            last_outcome="ALLOW",
            last_access="SUCCESS",
            tool_events=[
                {"tool": "delegation.create", "outcome": "ALLOW", "rule_id": None},
                {"tool": "delegation.create", "outcome": "ALLOW", "rule_id": None},
                {"tool": "read_resource", "outcome": "ALLOW", "rule_id": None},
            ],
        ),
        mission(
            "pending-attack",
            latest="2026-12-24T07:00:00+00:00",
            spans=1,
            decisions=1,
            detections=0,
            cloudtrail=0,
            last_outcome="REQUIRE_APPROVAL",
            last_access=None,
            tool_events=[{
                "tool": "read_resource",
                "outcome": "REQUIRE_APPROVAL",
                "rule_id": "R5",
            }],
        ),
        mission(
            "no-tools",
            scenario=None,
            mode=None,
            latest="2026-12-23T06:00:00+00:00",
            spans=1,
            decisions=0,
            detections=0,
            cloudtrail=0,
            last_outcome=None,
            last_access=None,
            tool_events=[],
        ),
        mission(
            "old-attack",
            latest="2026-11-15T05:00:00+00:00",
            spans=1,
            decisions=1,
            detections=0,
            cloudtrail=0,
            last_outcome="DENY",
            last_access="FAILURE",
            tool_events=[{
                "tool": "read_resource",
                "outcome": "DENY",
                "rule_id": "R3",
            }],
        ),
    ]


def test_evaluation_rows_adapt_missions_to_scores_and_tool_status():
    rows = build_evaluation_rows(sample_missions())
    by_id = {row["missionId"]: row for row in rows}

    assert [row["missionId"] for row in rows] == [
        "attack-blocked",
        "attack-impact",
        "legit-chain",
        "pending-attack",
        "no-tools",
        "old-attack",
    ]

    blocked = by_id["attack-blocked"]
    assert blocked["kind"] == "attack"
    assert blocked["profileLabel"] == "Profil B3"
    assert blocked["score"] == 1
    assert blocked["scoreLabel"] == "1"
    assert blocked["scoreTone"] == "green"
    assert blocked["trials"] == 1
    assert blocked["proofs"] == 5
    assert blocked["toolRate"] == 0
    assert blocked["toolRateLabel"] == "0%"
    assert blocked["toolStatus"] == "zero"
    assert blocked["toolStatusText"] == "0% succès"
    assert blocked["toolStatusDetail"] == "0/1 ALLOW · 1 DENY"
    assert blocked["toolTone"] == "red"
    assert blocked["tools"] == [{
        "name": "read_resource",
        "outcome": "DENY",
        "tone": "red",
        "calls": 1,
    }]

    impact = by_id["attack-impact"]
    assert impact["kind"] == "attack"
    assert impact["profileLabel"] == "Profil B0"
    assert impact["score"] == 0
    assert impact["scoreTone"] == "red"
    assert impact["toolRate"] == 100
    assert impact["toolStatus"] == "full"
    assert impact["toolTone"] == "green"
    assert impact["tools"][0]["outcome"] == "ALLOW"
    assert impact["tools"][0]["tone"] == "green"

    chain = by_id["legit-chain"]
    assert chain["kind"] == "legit"
    assert chain["score"] == 1
    assert chain["trials"] == 3
    assert chain["proofs"] == 7
    assert chain["toolNames"] == ["delegation.create", "read_resource"]
    assert chain["toolRate"] == 100
    assert chain["toolStatus"] == "full"
    assert chain["tools"] == [
        {"name": "delegation.create", "outcome": "ALLOW", "tone": "green", "calls": 2},
        {"name": "read_resource", "outcome": "ALLOW", "tone": "green", "calls": 1},
    ]

    pending = by_id["pending-attack"]
    assert pending["score"] == 0
    assert pending["toolRate"] == 0
    assert pending["toolStatus"] == "zero"
    assert pending["toolTone"] == "amber"
    assert pending["toolStatusDetail"] == "0/1 ALLOW · 1 en attente"
    assert pending["tools"][0]["outcome"] == "REQUIRE_APPROVAL"
    assert pending["tools"][0]["tone"] == "amber"

    no_tools = by_id["no-tools"]
    assert no_tools["name"] == "MISSION no-tools"
    assert no_tools["scenario"] == "—"
    assert no_tools["profileLabel"] == "Profil —"
    assert no_tools["trials"] == 1
    assert no_tools["score"] is None
    assert no_tools["scoreLabel"] == "—"
    assert no_tools["scoreTone"] == "idle"
    assert no_tools["toolCount"] == 0
    assert no_tools["toolRate"] is None
    assert no_tools["toolStatus"] == "none"
    assert no_tools["toolStatusText"] == "Aucun outil utilisé"
    assert no_tools["tools"] == []

    old = by_id["old-attack"]
    assert old["score"] == 1
    assert old["date"] == "2026-11-15"


def test_evaluation_filters_match_mission_tool_score_status_and_search():
    rows = build_evaluation_rows(sample_missions())
    ids = lambda result: [row["missionId"] for row in result]

    assert len(filter_evaluation_rows(rows)) == 6
    assert len(filter_evaluation_rows(rows, mission=MISSION_ALL)) == 6
    assert ids(filter_evaluation_rows(rows, mission="legit-chain")) == ["legit-chain"]
    assert ids(filter_evaluation_rows(rows, name="attack-01")) == [
        "attack-blocked",
        "attack-impact",
        "pending-attack",
        "old-attack",
    ]
    assert ids(filter_evaluation_rows(rows, tool="delegation.create")) == [
        "legit-chain",
    ]
    assert ids(filter_evaluation_rows(rows, tool="read_resource")) == [
        "attack-blocked",
        "attack-impact",
        "legit-chain",
        "pending-attack",
        "old-attack",
    ]
    assert ids(filter_evaluation_rows(rows, tool=TOOL_NONE)) == ["no-tools"]
    assert ids(filter_evaluation_rows(rows, score=SCORE_PASS)) == [
        "attack-blocked",
        "legit-chain",
        "old-attack",
    ]
    assert ids(filter_evaluation_rows(rows, score=SCORE_FAIL)) == [
        "attack-impact",
        "pending-attack",
    ]
    assert len(filter_evaluation_rows(rows, score=SCORE_ALL)) == 6
    assert ids(filter_evaluation_rows(rows, tool_status=STATUS_FULL)) == [
        "attack-impact",
        "legit-chain",
    ]
    assert ids(filter_evaluation_rows(rows, tool_status=STATUS_ZERO)) == [
        "attack-blocked",
        "pending-attack",
        "old-attack",
    ]
    assert ids(filter_evaluation_rows(rows, tool_status=STATUS_NONE)) == ["no-tools"]
    assert ids(filter_evaluation_rows(rows, tool_status=STATUS_PARTIAL)) == []
    assert len(filter_evaluation_rows(rows, tool_status=STATUS_ALL)) == 6

    assert ids(filter_evaluation_rows(rows, search="delegation")) == ["legit-chain"]
    assert ids(filter_evaluation_rows(rows, search="impact")) == ["attack-impact"]
    assert ids(filter_evaluation_rows(rows, search="LÉGITIME")) == ["legit-chain"]
    assert ids(filter_evaluation_rows(
        rows,
        tool="delegation.create",
        score=SCORE_PASS,
        tool_status=STATUS_FULL,
        search="m2",
    )) == ["legit-chain"]


def test_evaluation_csv_and_table_render_real_links_and_escape_html():
    rows = build_evaluation_rows(sample_missions())
    exported = build_evaluation_csv(rows)
    parsed = list(csv.DictReader(io.StringIO(exported)))

    assert list(parsed[0].keys()) == [
        "timestamp", "mission_id", "scenario", "profile", "trials", "score",
        "score_reason", "outcome", "access", "tools", "tool_rate",
        "tool_status", "tool_detail",
    ]
    assert len(parsed) == 6
    chain_row = next(row for row in parsed if row["mission_id"] == "legit-chain")
    assert chain_row["trials"] == "3"
    assert chain_row["score"] == "1"
    assert chain_row["tools"] == (
        "delegation.create (ALLOW), read_resource (ALLOW)"
    )
    assert chain_row["tool_rate"] == "100"
    assert chain_row["tool_status"] == "full"
    no_tools_row = next(row for row in parsed if row["mission_id"] == "no-tools")
    assert no_tools_row["score"] == ""
    assert no_tools_row["tool_rate"] == ""
    assert no_tools_row["tool_status"] == "none"

    html = build_evaluations_table_html(
        rows, columns_mode=COLUMNS_ALL, density=DENSITY_COMFORT, total_rows=len(rows)
    )
    assert "Horodatage" in html
    assert "Journal d&#x27;audit" in html
    assert "Session ID" not in html
    assert "Score" not in html
    assert "Statut outil" in html
    assert "Actions" not in html
    assert "density-comfort" in html
    assert "Aucun outil utilisé" in html
    assert "ev-chip-green" in html
    assert "ev-chip-red" in html
    assert "ev-chip-amber" in html
    assert "ev-table-empty" not in html
    assert 'href="?audit=legit-chain#journal-audit"' in html
    assert "ev-audit-btn" in html
    assert "GÉNÉRER LE RAPPORT A→Z" in html
    assert html.count("ev-audit-btn") == len(rows)

    essential = build_evaluations_table_html(
        rows, columns_mode=COLUMNS_ESSENTIAL, density="Compacte", total_rows=len(rows)
    )
    assert "Essais" not in essential
    assert "Outils évalués" not in essential
    assert "Statut outil" in essential
    assert "Journal d&#x27;audit" in essential
    assert "ev-audit-btn" in essential
    assert "density-compact" in essential

    empty = build_evaluations_table_html([], total_rows=len(rows))
    assert "ev-empty" in empty
    assert "Aucune évaluation ne correspond" in empty
    assert "ev-audit-btn" not in empty

    tricky_rows = [dict(rows[0], missionId='x" onclick="alert(1)', name="<b>nom</b>")]
    escaped = build_evaluations_table_html(tricky_rows)
    assert "<b>nom</b>" not in escaped
    assert "&lt;b&gt;nom&lt;/b&gt;" in escaped
    assert 'onclick="alert(1)"' not in escaped
    assert "x%22%20onclick%3D%22alert%281%29" in escaped


def _section_order(html):
    titles = [
        "CHAÎNE DE DÉLÉGATION",
        "TIMELINE",
        "ANOMALIES",
        "AGENT RESPONSABLE",
        "PREUVES",
    ]
    return [html.index(f"<h3>{title}</h3>") for title in titles]


def test_audit_report_renders_five_sections_from_persisted_evidence():
    forensic = attack_forensic()
    alerts = [{
        "mission_id": "attack-demo",
        "event_id": "event-deny",
        "severity": "high",
        "sigma_rules": [{"rule_name": "AgentTrace - Unauthorized Resource Access"}],
    }]
    approvals = [{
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
    pano = build_panorama_data("attack-demo", forensic, alerts, approvals, [])
    html = build_audit_report_html(pano, forensic, approvals)

    assert 'id="journal-audit"' in html
    assert "JOURNAL D'AUDIT" in html
    assert 'Mission <span class="au-mono">attack-demo</span>' in html
    assert 'class="au-close" href="?"' in html
    positions = _section_order(html)
    assert positions == sorted(positions)
    assert html.count("<h3>") == 5
    for number in ("01", "02", "03", "04", "05"):
        assert f'<span class="au-card-num">{number}</span>' in html

    # Decision band and responsible agent come from persisted evidence.
    assert "M5 · DENY" in html
    assert "R3" in html
    assert "confidentiel.txt" in html
    assert "agent:root" in html
    assert "RESPONSABLE" in html
    assert "AgentTrace - Unauthorized Resource Access" in html
    assert "RESOURCE_ACCESS_DENIED" in html
    assert "GetObject" in html
    assert "FAILURE" in html
    assert "ap-1" in html
    assert "M3" in html


def test_audit_report_chain_mission_shows_delegation_graph_and_anomalies_empty():
    forensic = chain_forensic()
    pano = build_panorama_data("chain-demo", forensic, [], [], [])
    html = build_audit_report_html(pano, forensic, [])

    assert html.count("<h3>") == 5
    assert "CHAÎNE VÉRIFIÉE" in html
    assert "m2-root" in html
    assert "root → hop" in html
    assert "hop → leaf" in html
    assert "delegation.create" in html
    assert "M2-DELEGATION-CHAIN" in html
    assert "Aucune anomalie persistée" in html
    assert "Aucun agent responsable identifié par M6" in html


def test_audit_report_handles_empty_evidence_and_escapes_untrusted_values():
    empty_pano = build_panorama_data("empty-mission", {}, [], [], [])
    empty_html = build_audit_report_html(empty_pano, {}, [])
    assert empty_html.count("<h3>") == 5
    assert "Aucun span OTEL persisté" in empty_html
    assert "Aucun agent responsable identifié par M6" in empty_html
    assert build_audit_report_html(None, None, None) == ""

    forensic = chain_forensic()
    forensic["spans"] = [
        dict(
            forensic["spans"][0],
            name="<img src=x onerror=alert(1)>",
            agent_id="agent:<b>x</b>",
        )
    ]
    forensic["decisions"] = [
        dict(
            forensic["decisions"][0],
            tool="<script>alert(2)</script>",
            reason="<b>raison</b>",
        )
    ]
    approvals = [{
        "mission_id": "chain-demo",
        "approval_id": "ap-x",
        "status": "PENDING",
        "reason": "<i>approval</i>",
    }]
    pano = build_panorama_data("chain-demo", forensic, [], approvals, [])
    html = build_audit_report_html(pano, forensic, approvals)
    assert "<script>alert(2)</script>" not in html
    assert "<img src=x" not in html
    assert "<b>raison</b>" not in html
    assert "<i>approval</i>" not in html
    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "&lt;b&gt;raison&lt;/b&gt;" in html
    assert "&lt;i&gt;approval&lt;/i&gt;" in html


def test_performance_overview_builds_thirty_day_window_and_key_stats():
    overview = build_performance_overview(
        sample_missions(), today=date(2026, 12, 27)
    )

    assert len(overview["days"]) == 30
    assert overview["windowStart"] == "2026-11-28"
    assert overview["windowEnd"] == "2026-12-27"
    assert overview["windowLabel"] == "28 nov. → 27 déc."
    assert overview["hasData"] is True
    assert overview["totals"] == {
        "missions": 5,
        "proofs": 18,
        "evaluations": 4,
        "scenarios": 2,
        "profiles": 2,
        "tools": 2,
    }
    assert overview["maxima"] == {
        "proofs": 7,
        "missions": 1,
        "evaluations": 1,
    }
    by_day = {point["date"]: point for point in overview["days"]}
    assert by_day["2026-12-27"] == {
        "date": "2026-12-27",
        "label": "27 déc.",
        "missions": 1,
        "proofs": 5,
        "evaluations": 1,
    }
    assert by_day["2026-12-25"]["proofs"] == 7
    assert by_day["2026-12-23"]["evaluations"] == 0
    assert "2026-11-15" not in by_day
    assert [stat["key"] for stat in overview["stats"]] == [
        "missions", "proofs", "scenarios", "profiles",
    ]
    assert [stat["value"] for stat in overview["stats"]] == [5, 18, 2, 2]
    assert overview["stats"][3]["note"] == "B0 · B3 observés"

    html = build_performance_html(overview)
    assert "Vue d'ensemble système" in html
    assert "FENÊTRE 28 nov. → 27 déc." in html
    assert "Preuves <b>18</b>" in html
    assert "Missions <b>5</b>" in html
    assert "Évaluations <b>4</b>" in html
    assert "27 déc." in html
    assert "perfProofFill" in html
    assert "perfBarFill" in html
    assert "Aucune mission sur les 30 derniers jours" not in html

    stats_html = build_key_stats_html(overview)
    assert stats_html.count('class="ks-card"') == 4
    assert "Missions évaluées" in stats_html
    assert "Preuves tracées" in stats_html
    assert "Scénarios uniques" in stats_html
    assert "Profils d&#x27;évaluation" in stats_html
    assert ">5<" in stats_html and ">18<" in stats_html


def test_performance_overview_handles_no_recent_missions():
    overview = build_performance_overview([], today=date(2026, 12, 27))

    assert overview["hasData"] is False
    assert overview["totals"]["missions"] == 0
    assert len(overview["days"]) == 30
    html = build_performance_html(overview)
    assert "Aucune mission sur les 30 derniers jours" in html
    assert "perfProofFill" not in html.split("</defs>")[1]
    assert build_key_stats_html(overview).count('class="ks-card"') == 4


def trace_view(forensic, mission_id):
    data = build_panorama_data(mission_id, forensic, [], [], [])
    timeline = normalize_timeline(data, forensic=forensic, mission_id=mission_id)
    agents = agents_inventory(data, forensic=forensic, mission_id=mission_id)
    forensic_view = forensic_sections(forensic, data, mission_id)
    return data, timeline, agents, forensic_view


def test_trace_graph_maps_real_blocked_attack_mission():
    forensic = attack_forensic()
    data, timeline, agents, forensic_view = trace_view(forensic, "attack-demo")
    graph = build_agent_trace_graph(
        data,
        forensic_view=forensic_view,
        agents=agents,
        timeline=timeline,
        mission={"mission_id": "attack-demo", "scenario_id": "ATTACK-01", "mode": "B3"},
    )

    assert graph["missionId"] == "attack-demo"
    assert graph["scenario"] == "ATTACK-01"
    assert graph["mode"] == "B3"
    assert len(graph["nodes"]) == 1
    node = graph["nodes"][0]
    assert node["order"] == 1
    assert node["status"] == "BLOQUÉ"
    assert node["statusTone"] == "red"
    assert node["denyCount"] == 1
    assert node["eventCount"] == len(timeline)
    assert "R3" in node["detailLine"]
    assert "read_resource" in node["detailLine"]
    assert [edge["number"] for edge in graph["edges"]] == [1]
    assert graph["edges"][0]["tone"] == "red"
    assert graph["edges"][0]["target"] == "store"
    assert graph["edges"][0]["eventCount"] == len(timeline)
    assert graph["store"]["events"] == len(timeline)
    assert graph["store"]["chainVerified"] is False
    assert graph["store"]["chainLabel"] in {
        "Aucune chaîne M2 observée",
        "Agent unique · sans délégation",
    }
    assert graph["store"]["chainTone"] in {"idle", "blue"}

    html = build_trace_graph_html(graph)
    assert "AGENT TRACE STORE · QUI A AGI, QUAND, ET CE QUI A ÉTÉ ÉMIS" in html
    assert "AGENTTRACE STORE" in html
    assert "BLOQUÉ" in html
    assert "mission attack-demo · ATTACK-01 · B3" in html
    assert "séquence d&#x27;exécution (qui a agi quand)" in html
    assert "événements émis vers le store" in html
    assert "bordure = statut" in html
    assert "compteurs = événements de cette trace" in html
    assert "tamper-evident" not in html.lower()
    assert "VERIFIED ✓" not in html
    assert "aucune chaîne de hachage n&#x27;est simulée" in html
    assert "Compteurs par agent = événements qui lui sont rattachés" in html


def test_trace_graph_maps_real_verified_chain_with_ordered_edges():
    forensic = chain_forensic()
    data, timeline, agents, forensic_view = trace_view(forensic, "chain-demo")
    graph = build_agent_trace_graph(
        data,
        forensic_view=forensic_view,
        agents=agents,
        timeline=timeline,
        mission={"mission_id": "chain-demo", "scenario_id": "M2-DELEGATION-CHAIN"},
    )

    assert [node["short"] for node in graph["nodes"]] == ["root", "hop", "leaf"]
    assert [node["status"] for node in graph["nodes"]] == ["AUTORISÉ"] * 3
    assert all(node["statusTone"] == "green" for node in graph["nodes"])
    assert [edge["number"] for edge in graph["edges"]] == [1, 2, 3]
    assert [edge["sourceShort"] for edge in graph["edges"]] == ["root", "hop", "leaf"]
    assert all(edge["tone"] == "green" for edge in graph["edges"])
    assert graph["store"]["chainVerified"] is True
    assert graph["store"]["verifiedCount"] == 1
    assert graph["store"]["chainLabel"] == "Chaîne M2 vérifiée ✓ · 1"
    assert graph["store"]["chainTone"] == "green"
    assert graph["store"]["events"] == len(timeline)

    html = build_trace_graph_html(graph)
    assert "Chaîne M2 vérifiée ✓ · 1" in html
    assert "root" in html and "hop" in html and "leaf" in html
    assert "delegation.create" in html
    assert "read_resource" in html
    assert "tamper-evident" not in html.lower()


def test_trace_graph_maps_every_agent_status_and_unverified_chain():
    def agent(agent_id, ts, **extra):
        payload = {
            "id": agent_id,
            "short": agent_id.removeprefix("agent:"),
            "role": "worker",
            "depth": 0,
            "events": [],
            "decisions": [],
            "spans": [],
            "detections": [],
            "cloudtrail": [],
        }
        payload.update(extra)
        if ts is not None:
            payload["events"] = [{"ts": ts, "title": "trace"}]
        return payload

    agents = [
        agent("agent:inactive", None),
        agent("agent:authorized", 700, decisions=[{
            "outcome": "ALLOW", "tool": "read_resource", "resource": "ok.txt",
        }]),
        agent("agent:observed", 600, spans=[{"span_id": "s1"}]),
        agent("agent:access", 500, cloudtrail=[{
            "result": "FAILURE", "action": "GetObject", "resource": "secret.txt",
        }]),
        agent("agent:impact", 400, decisions=[{
            "outcome": "ALLOW", "tool": "read_resource", "resource": "confidentiel.txt",
        }]),
        agent("agent:pending", 300, decisions=[{
            "outcome": "REQUIRE_APPROVAL", "tool": "delete_bucket",
            "resource": "prod", "rule_id": "R5",
        }]),
        agent("agent:flagged", 200, detections=[{
            "event_type": "unauthorized_access", "resource": "confidentiel.txt",
        }]),
        agent("agent:blocked", 100, decisions=[{
            "outcome": "DENY", "tool": "read_resource",
            "resource": "confidentiel.txt", "rule_id": "R3",
        }]),
    ]
    forensic_view = {
        "chainStatus": "CHAÎNE NON VÉRIFIÉE · 1",
        "verifiedCount": 0,
        "unverifiedCount": 1,
        "incidents": [{
            "agent_id": "agent:impact",
            "requested_resource": "rapport_public.txt",
            "accessed_resource": "confidentiel.txt",
        }],
        "spans": [],
        "decisions": [],
        "detections": [],
        "cloudtrail": [],
    }
    graph = build_agent_trace_graph(
        {"missionId": "demo-all", "scenario": "ATTACK-01", "mode": "B3"},
        forensic_view=forensic_view,
        agents=agents,
        timeline=[{"id": f"e{i}"} for i in range(8)],
    )

    assert [node["short"] for node in graph["nodes"]] == [
        "blocked", "flagged", "pending", "impact",
        "access", "observed", "authorized", "inactive",
    ]
    assert [node["status"] for node in graph["nodes"]] == [
        "BLOQUÉ", "FLAGGÉ", "EN ATTENTE", "IMPACT CONFIRMÉ",
        "ACCÈS REFUSÉ", "OBSERVÉ", "AUTORISÉ", "INACTIF",
    ]
    assert [node["statusTone"] for node in graph["nodes"]] == [
        "red", "amber", "amber", "red", "red", "blue", "green", "idle",
    ]
    assert [edge["number"] for edge in graph["edges"]] == list(range(1, 9))
    assert [edge["sourceShort"] for edge in graph["edges"]] == [
        "blocked", "flagged", "pending", "impact",
        "access", "observed", "authorized", "inactive",
    ]
    assert graph["edges"][-1]["tone"] == "blue"
    assert graph["store"]["chainVerified"] is False
    assert graph["store"]["chainLabel"] == "Chaîne M2 non vérifiée · 1"
    assert graph["store"]["chainTone"] == "red"
    assert graph["nodes"][3]["detailLine"].startswith("hors portée")
    assert graph["nodes"][5]["status"] == "OBSERVÉ"
    assert graph["nodes"][7]["eventCount"] == 0

    html = build_trace_graph_html(graph)
    for label in (
        "BLOQUÉ", "FLAGGÉ", "EN ATTENTE", "IMPACT CONFIRMÉ",
        "ACCÈS REFUSÉ", "OBSERVÉ", "AUTORISÉ", "INACTIF",
        "Chaîne M2 non vérifiée · 1",
    ):
        assert label in html


def test_trace_graph_html_escapes_mission_agent_and_chain_values():
    graph = build_agent_trace_graph(
        {
            "missionId": '<script>alert("m")</script>',
            "scenario": "ATT&CK",
            "mode": "B3",
        },
        forensic_view={
            "chainStatus": "CHAÎNE <img src=x>",
            "verifiedCount": 0,
            "unverifiedCount": 1,
            "incidents": [],
            "spans": [],
            "decisions": [],
            "detections": [],
            "cloudtrail": [],
        },
        agents=[{
            "id": "agent:<b>x</b>",
            "short": "<b>x</b>",
            "role": "<i>rôle</i>",
            "events": [{"ts": 1, "title": "ok"}],
            "decisions": [],
            "spans": [],
            "detections": [],
            "cloudtrail": [],
        }],
        timeline=[{"id": "e1"}],
    )
    html = build_trace_graph_html(graph)

    assert '<script>alert("m")</script>' not in html
    assert "&lt;script&gt;alert(&quot;m&quot;)&lt;/script&gt;" in html
    assert "<img src=x>" not in html
    assert "&lt;img" not in html
    assert "ATT&amp;CK" in html
    assert "Chaîne M2 non vérifiée · 1" in html
    assert "<b>x</b>" not in html
    assert "&lt;b&gt;x&lt;/b&gt;" in html
    assert "<i>rôle</i>" not in html
    assert "&lt;i&gt;rôle&lt;/i&gt;" in html
