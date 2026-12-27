import networkx as nx

from backend.tests.test_panorama import (
    attack_forensic,
    attack_soc_alerts,
    chain_forensic,
)
from dashboard.panorama import build_panorama_data, build_panorama_html
from dashboard.soc_model import (
    EVALUATION_PROFILES,
    LAB_LOGS_DISCLAIMER,
    LAYERS,
    agents_inventory,
    build_architecture_graph,
    build_attack_calls,
    build_correlation_timeline,
    build_mission_context,
    build_profile_comparison,
    build_three_phase_story,
    build_verdict,
    event_at_cursor,
    forensic_sections,
    graph_state_at,
    inspect_edge,
    inspect_node,
    layer_nodes,
    normalize_timeline,
    state_label,
    verification_ok,
)


def attack_data(permissions=False):
    forensic = attack_forensic()
    if permissions:
        forensic["decisions"][0].update({
            "effective_permissions": ["read_resource"],
            "required_permissions": [
                "read_resource",
                "resource:confidentiel.txt",
            ],
            "missing_permissions": ["resource:confidentiel.txt"],
            "intent_resources": ["rapport_public.txt"],
            "intent_actions": ["read"],
        })
    return build_panorama_data(
        "attack-demo",
        forensic,
        attack_soc_alerts(),
        [],
        [],
    )


def chain_data():
    return build_panorama_data("chain-demo", chain_forensic(), [], [], [])


def test_architecture_graph_is_a_directed_five_layer_networkx_graph():
    data = attack_data()
    graph = build_architecture_graph(data)

    assert isinstance(graph, nx.DiGraph)
    assert not graph.is_multigraph()
    assert graph.number_of_nodes() == len(data["nodes"]) == 15
    assert graph.number_of_edges() == len(data["edges"])
    assert graph.graph["mission_id"] == "attack-demo"
    assert graph.graph["layers"] == [layer["id"] for layer in LAYERS]
    assert len(LAYERS) == 5

    covered = set()
    for layer in LAYERS:
        nodes = layer_nodes(graph, layer["id"])
        assert nodes
        covered.update(nodes)
        assert set(layer["nodes"]) == set(nodes)
        for node_id in nodes:
            assert graph.nodes[node_id]["layer"] == layer["id"]
            assert graph.nodes[node_id]["layer_title"] == layer["title"]
            assert graph.nodes[node_id]["id"] == node_id
    assert covered == set(graph.nodes)

    for edge in data["edges"]:
        assert graph.has_edge(edge["from"], edge["to"])
        attrs = graph.edges[edge["from"], edge["to"]]
        assert attrs["id"] == edge["id"]
        assert attrs["from_id"] == edge["from"]
        assert attrs["to_id"] == edge["to"]
        assert attrs["state"] == edge["state"]
        assert attrs["evidence_count"] == len(edge["evidence"])


def test_graph_state_at_cursor_follows_recorded_events_only():
    data = attack_data()
    graph = build_architecture_graph(data)
    total = len(data["events"])
    assert total > 0

    before = graph_state_at(data, 0, graph)
    assert before["cursor"] == 0
    assert before["totalEvents"] == total
    assert before["executedNodes"] == []
    assert before["executedEdges"] == []
    assert all(info["state"] == "idle" for info in before["nodes"].values())
    assert all(info["state"] == "idle" for info in before["edges"].values())
    assert before["suspectAgent"] is None
    assert before["decisionPaths"] == []
    assert before["graph"].nodes["gateway"]["state"] == "idle"
    # Original graph is never mutated by a replay snapshot.
    assert graph.nodes["gateway"]["state"] != "idle"

    deny_event = next(
        event for event in data["events"]
        if event["kind"] == "decision" and event["tone"] == "bad"
    )
    cursor_before = deny_event["order"]
    just_before = graph_state_at(data, cursor_before)
    assert just_before["nodes"]["gateway"]["state"] != "bad"
    assert just_before["nodes"]["main"]["state"] != "responsible"
    assert just_before["suspectAgent"] is None

    after = graph_state_at(data, deny_event["order"] + 1)
    assert after["nodes"]["gateway"]["state"] == "bad"
    assert after["nodes"]["policy"]["state"] == "bad"
    assert after["nodes"]["decision_log"]["state"] == "bad"
    assert after["nodes"]["main"]["state"] == "responsible"
    assert after["edges"]["agent_gateway"]["state"] == "bad"
    assert after["edges"]["policy_gateway"]["state"] == "bad"
    assert after["edges"]["gateway_policy"]["state"] == "active"
    assert after["suspectAgent"] == "main"
    assert "agent_gateway" in after["decisionPaths"]
    assert "gateway_policy" in after["decisionPaths"]
    assert "policy_gateway" in after["decisionPaths"]
    assert after["decisionOutcome"] == "DENY"
    assert after["nodes"]["gateway"]["state"] == after["graph"].nodes["gateway"]["state"]
    assert after["graph"]["main"]["gateway"]["state"] == "bad"

    # Components without any persisted evidence stay grey even at the end.
    final = graph_state_at(data, total)
    assert final["nodes"]["user"]["state"] == "idle"
    assert final["nodes"]["m3"]["state"] == "idle"
    assert final["nodes"]["sub_a"]["state"] == "idle"
    assert final["nodes"]["sub_b"]["state"] == "idle"
    assert final["edges"]["main_sub_a"]["state"] == "idle"
    assert final["edges"]["sub_a_sub_b"]["state"] == "idle"
    assert final["nodes"]["m4"]["state"] == "bad"
    for node_id in final["executedNodes"]:
        assert final["nodes"][node_id]["evidenceCount"] > 0
    for edge_id in final["executedEdges"]:
        assert final["edges"][edge_id]["evidenceCount"] > 0
    # Cursor is clamped to the timeline bounds.
    assert graph_state_at(data, total + 50)["cursor"] == total
    assert graph_state_at(data, -5)["cursor"] == 0


def test_graph_state_reports_allow_decision_without_suspect():
    data = chain_data()
    graph = build_architecture_graph(data)
    before = graph_state_at(data, 1, graph)
    assert before["decisionOutcome"] is None
    final = graph_state_at(data, len(data["events"]), graph)
    assert final["decisionOutcome"] == "ALLOW"
    assert final["suspectAgent"] is None
    assert final["decisionPaths"] == []


def test_graph_state_handles_zero_event_mission():
    data = build_panorama_data(None, None, [], [], [])
    graph = build_architecture_graph(data)
    assert graph.number_of_nodes() == 15
    state = graph_state_at(data, 0, graph)
    assert state["totalEvents"] == 0
    assert state["executedNodes"] == []
    assert state["executedEdges"] == []
    assert all(info["state"] == "idle" for info in state["nodes"].values())
    assert normalize_timeline(data) == []
    assert event_at_cursor([], 0) is None
    assert agents_inventory(data) == []
    sections = forensic_sections({}, data, "empty")
    assert sections["hasEvidence"] is False
    assert sections["absence"]["spans"]
    assert sections["absence"]["decisions"]
    assert sections["absence"]["detections"]
    assert sections["absence"]["cloudtrail"]
    assert sections["absence"]["delegation"]
    assert "non établie" in sections["absence"]["correlations"]
    assert "non établie" in sections["attribution"]["message"].lower()
    assert sections["attribution"]["status"] == "NON ÉTABLIE"


def test_graph_state_handles_single_event_mission():
    forensic = {
        "mission_id": "single-demo",
        "spans": [{
            "name": "agent.main.execute",
            "agent_id": "agent:root",
            "span_id": "span-only",
            "parent_span_id": None,
            "trace_id": "trace-only",
            "start_time": 1_798_000_000_000_000_000,
            "end_time": 1_798_000_000_050_000_000,
            "attributes": {"scenario.id": "SINGLE"},
            "status": "OK",
        }],
        "decisions": [],
        "detections": [],
        "cloudtrail_events": [],
        "correlations": [],
        "agent_chains": [["agent:root"]],
        "verified_agent_chains": [],
        "unverified_agent_chains": [],
        "delegation_graph": {"nodes": [], "edges": []},
        "incidents": [],
    }
    data = build_panorama_data("single-demo", forensic, [], [], [])
    total = len(data["events"])
    assert total >= 1
    timeline = normalize_timeline(data, forensic, "single-demo")
    assert len(timeline) == total
    first = event_at_cursor(timeline, 1)
    assert first["index"] == 1
    assert first["mission_id"] == "single-demo"
    # Replay works for every cursor from 0 to total.
    states = [graph_state_at(data, cursor) for cursor in range(total + 1)]
    assert all(state["cursor"] == cursor for cursor, state in enumerate(states))
    assert states[0]["executedNodes"] == []
    assert states[-1]["executedNodes"]


def test_normalize_timeline_exposes_mission_category_and_agent():
    forensic = attack_forensic()
    data = build_panorama_data(
        "attack-demo", forensic, attack_soc_alerts(), [], [],
    )
    timeline = normalize_timeline(data, forensic, "attack-demo")
    assert len(timeline) == len(data["events"]) > 0
    assert [item["index"] for item in timeline] == list(
        range(1, len(timeline) + 1)
    )
    timestamps = [item["ts"] for item in timeline]
    assert timestamps == sorted(timestamps)
    for item in timeline:
        assert item["mission_id"] == "attack-demo"
        assert item["category"]
        assert item["categoryLabel"]
        assert item["timestamp"] != "—"
        assert item["title"]
        assert isinstance(item["targets"], list)

    kinds = {item["category"] for item in timeline}
    assert {"span", "decision", "cloudtrail", "detection"} <= kinds
    decision_items = [item for item in timeline if item["category"] == "decision"]
    assert decision_items
    assert all(item["agent"] == "agent:root" for item in decision_items)
    cloudtrail_items = [
        item for item in timeline if item["category"] == "cloudtrail"
    ]
    assert cloudtrail_items[0]["agent"] == "agent:root"
    assert cloudtrail_items[0]["fields"]
    detection_items = [
        item for item in timeline if item["category"] == "detection"
    ]
    assert detection_items[0]["agent"] == "agent:root"


def test_agents_inventory_reports_roles_parents_permissions_and_delegations():
    forensic = attack_forensic()
    forensic["decisions"][0].update({
        "effective_permissions": ["read_resource"],
        "required_permissions": [
            "read_resource",
            "resource:confidentiel.txt",
        ],
        "missing_permissions": ["resource:confidentiel.txt"],
        "intent_resources": ["rapport_public.txt"],
        "intent_actions": ["read"],
    })
    data = build_panorama_data(
        "attack-demo", forensic, attack_soc_alerts(), [], [],
    )
    agents = agents_inventory(data, forensic, "attack-demo")
    assert len(agents) == 1
    root = agents[0]
    assert root["id"] == "agent:root"
    assert root["short"] == "root"
    assert root["mission"] == "attack-demo"
    assert root["role"] == "Agent principal (racine)"
    assert root["parent"] is None
    assert root["parentAgent"] is None
    assert root["depth"] == 0
    assert root["node"] == "main"
    assert root["heldPermissions"] == ["read_resource"]
    assert root["permissions"] == ["read_resource"]
    assert root["requiredPermissions"] == [
        "read_resource", "resource:confidentiel.txt",
    ]
    assert root["missingPermissions"] == ["resource:confidentiel.txt"]
    assert root["scopeResources"] == ["rapport_public.txt"]
    assert root["scopeActions"] == ["read"]
    assert len(root["spans"]) == 2
    assert len(root["decisions"]) == 1
    assert len(root["detections"]) == 1
    assert len(root["cloudtrail"]) == 1
    assert root["cloudtrail"][0]["result"] == "FAILURE"
    assert root["events"]

    chain_forensic_data = chain_forensic()
    chain = agents_inventory(
        chain_data(), chain_forensic_data, "chain-demo",
    )
    assert [agent["id"] for agent in chain] == [
        "agent:root", "agent:hop", "agent:leaf",
    ]
    by_id = {agent["id"]: agent for agent in chain}
    assert by_id["agent:root"]["role"] == "Agent principal (racine)"
    assert by_id["agent:root"]["parent"] is None
    assert by_id["agent:root"]["children"] == ["agent:hop"]
    assert by_id["agent:root"]["depth"] == 0
    assert by_id["agent:hop"]["role"] == "Sous-agent délégué (relais)"
    assert by_id["agent:hop"]["parent"] == "agent:root"
    assert by_id["agent:hop"]["children"] == ["agent:leaf"]
    assert by_id["agent:hop"]["depth"] == 1
    assert by_id["agent:leaf"]["role"] == "Agent de ressources (exécutant)"
    assert by_id["agent:leaf"]["parent"] == "agent:hop"
    assert by_id["agent:leaf"]["depth"] == 2
    assert by_id["agent:leaf"]["cloudtrail"][0]["result"] == "SUCCESS"
    for agent in chain:
        assert agent["mission"] == "chain-demo"
        assert len(agent["spans"]) == 1
        assert agent["delegationHistory"]
    assert by_id["agent:root"]["delegatedPermissions"] == []
    assert by_id["agent:hop"]["delegatedPermissions"] == [
        "read_resource", "resource.read",
    ]
    assert by_id["agent:leaf"]["delegatedPermissions"] == [
        "read_resource", "resource.read",
    ]
    assert by_id["agent:hop"]["delegationGraphIncoming"][0]["source"] == "agent:root"
    assert by_id["agent:leaf"]["delegationGraphIncoming"][0]["target"] == "agent:leaf"
    assert all(agent["parent"] is not None for agent in chain[1:])

    live_chain = chain_forensic()
    live_chain["decisions"][0].update({
        "effective_permissions": ["read_resource", "resource.read"],
        "agent_permissions": ["read_resource", "resource.read"],
    })
    live_agents = agents_inventory(chain_data(), live_chain, "chain-demo")
    live_root = {agent["id"]: agent for agent in live_agents}["agent:root"]
    assert live_root["heldPermissions"] == ["read_resource", "resource.read"]
    assert live_root["delegationGraphOutgoing"][0]["permissions"] == [
        "read_resource", "resource.read",
    ]
    assert live_root["delegationGraphOutgoing"][0]["active"] is True


def test_inspect_node_exposes_rules_decisions_and_resource_evidence():
    data = attack_data()
    forensic = attack_forensic()

    policy = inspect_node(data, "policy", forensic)
    assert policy["layer"] == "access"
    assert policy["layerTitle"] == "CONTRÔLE D'ACCÈS"
    assert policy["stateLabel"] == "REFUSÉ / INCIDENT"
    assert policy["decision"]["outcome"] == "DENY"
    assert policy["decision"]["ruleId"] == "R3"
    assert policy["decision"]["missingPermissions"] == [
        "resource:confidentiel.txt",
    ]
    assert [rule["id"] for rule in policy["rules"]] == [
        "R1", "R2", "R3", "R4", "R5", "R6", "R7",
    ]
    statuses = {rule["id"]: rule["status"] for rule in policy["rules"]}
    assert statuses["R1"] == "passed"
    assert statuses["R2"] == "passed"
    assert statuses["R3"] == "triggered"
    assert statuses["R4"] == "not_evaluated"
    assert all(rule["description"].startswith("Contrôle :") for rule in policy["rules"])
    assert policy["decisionParameters"]["resource"] == "confidentiel.txt"
    assert policy["evidence"]

    gateway = inspect_node(data, "gateway", forensic)
    assert gateway["decision"]["outcome"] == "DENY"
    assert gateway["decision"]["ruleId"] == "R3"
    assert gateway["evidence"]

    resource = inspect_node(data, "storage", forensic)
    assert resource["layer"] == "execution"
    assert resource["cloudtrail"][0]["eventName"] == "GetObject"
    assert resource["cloudtrail"][0]["result"] == "FAILURE"
    assert resource["attempts"][0]["outcome"] == "DENY"
    assert resource["attempts"][0]["agent"] == "agent:root"

    agent_node = inspect_node(data, "main", forensic)
    assert agent_node["relatedAgents"][0]["id"] == "agent:root"
    assert inspect_node(data, "unknown", forensic) is None


def test_inspect_edge_exposes_transmitted_permissions_and_delegation():
    data = chain_data()
    forensic = chain_forensic()
    edge = inspect_edge(data, "main_sub_a", forensic)
    assert edge["from"] == "main"
    assert edge["to"] == "sub_a"
    assert edge["fromLabel"] == "AGENT PRINCIPAL"
    assert edge["toLabel"] == "SOUS-AGENT A"
    assert edge["state"] == "ok"
    assert edge["stateLabel"] == "AUTORISÉ"
    assert "read_resource" in edge["permissions"]
    assert "resource.read" in edge["permissions"]
    assert edge["delegations"][0]["source"] == "agent:root"
    assert edge["delegations"][0]["target"] == "agent:hop"
    assert edge["delegations"][0]["active"] is True
    assert edge["evidence"]

    attack_edge = inspect_edge(attack_data(), "agent_gateway", attack_forensic())
    assert attack_edge["from"] == "main"
    assert attack_edge["to"] == "gateway"
    assert attack_edge["state"] == "bad"
    assert "resource:confidentiel.txt" in attack_edge["permissions"]
    assert attack_edge["eventIds"]
    assert inspect_edge(data, "missing_edge", forensic) is None


def test_forensic_sections_correlate_evidence_and_confirm_attribution():
    forensic = attack_forensic()
    forensic["correlations"] = [{
        "trace_id": "trace-1",
        "span_id": "span-res",
        "event_id": "ct-1",
        "agent_id": "agent:root",
        "access_status": "FAILURE",
        "event": {
            "eventName": "GetObject",
            "eventTime": "2026-12-26T21:00:00.070000+00:00",
        },
    }]
    data = build_panorama_data(
        "attack-demo", forensic, attack_soc_alerts(), [], [],
    )
    sections = forensic_sections(forensic, data, "attack-demo")

    assert sections["hasEvidence"] is True
    assert sections["mission_id"] == "attack-demo"
    assert len(sections["spans"]) == 2
    assert sections["spans"][0]["name"] == "agent.main.execute"
    assert sections["spans"][0]["agent"] == "agent:root"
    assert sections["spans"][1]["parent_span_id"] == "span-main"
    assert sections["relations"][0]["parentSpanId"] == "span-main"
    assert sections["relations"][0]["childSpanId"] == "span-res"
    assert sections["decisions"][0]["outcome"] == "DENY"
    assert sections["decisions"][0]["rule_id"] == "R3"
    assert sections["detections"][0]["event_type"] == "unauthorized_access"
    assert sections["cloudtrail"][0]["result"] == "FAILURE"
    assert sections["cloudtrail"][0]["traceId"] == "trace-1"
    assert sections["correlations"][0]["eventId"] == "ct-1"
    assert sections["correlations"][0]["spanId"] == "span-res"
    assert sections["correlations"][0]["accessStatus"] == "FAILURE"
    assert sections["absence"]["spans"] is None
    assert sections["absence"]["decisions"] is None
    assert sections["absence"]["detections"] is None
    assert sections["absence"]["cloudtrail"] is None
    assert sections["absence"]["correlations"] is None
    assert sections["absence"]["delegation"]
    assert sections["absence"]["incidents"]
    assert sections["absence"]["chains"]

    assert sections["chainStatus"] == "AGENT UNIQUE · SANS DÉLÉGATION"
    assert sections["chains"][0]["status"] == "NON ÉVALUÉE"
    assert sections["origin"]["ruleId"] == "R3"
    assert sections["deviation"]["missingPermissions"] == [
        "resource:confidentiel.txt",
    ]
    assert [rule["id"] for rule in sections["rulesInvolved"]] == [
        "R1", "R2", "R3",
    ]
    attribution = sections["attribution"]
    assert attribution["status"] == "ÉTAYÉE"
    assert attribution["responsible"]["agentId"] == "agent:root"
    assert "DÉTECTION M4" in attribution["certainty"]
    assert attribution["caveat"] is None
    assert "agent:root" in attribution["message"]
    assert [q["id"] for q in sections["questions"]] == [
        "how", "protection", "evidence",
    ]
    assert sections["evidenceCounts"]["correlations"] == 1


def test_forensic_sections_keep_unverified_chain_and_absent_evidence_explicit():
    forensic = chain_forensic()
    forensic["verified_agent_chains"] = []
    forensic["unverified_agent_chains"] = [["agent:root", "agent:hop", "agent:leaf"]]
    data = build_panorama_data(
        "chain-demo", forensic, [], [], [],
    )
    sections = forensic_sections(forensic, data, "chain-demo")

    assert sections["chainStatus"] == "NON VÉRIFIÉE"
    assert sections["verifiedCount"] == 0
    assert sections["unverifiedCount"] == 1
    assert sections["chains"][0]["status"] == "NON VÉRIFIÉE"
    assert "NON VÉRIFIÉE" in sections["absence"]["chains"]
    assert sections["absence"]["detections"]
    assert sections["absence"]["incidents"]
    assert "non établie" in sections["absence"]["correlations"]
    assert sections["attribution"]["status"] == "NON ÉTABLIE"
    assert sections["attribution"]["responsible"] is None
    assert "non établie" in sections["attribution"]["message"].lower()
    assert sections["attribution"]["caveat"]
    assert verification_ok(sections["chainStatus"], 0) is False

    verified = chain_forensic()
    verified_data = build_panorama_data(
        "chain-demo", verified, [], [], [],
    )
    verified_sections = forensic_sections(
        verified, verified_data, "chain-demo",
    )
    assert verified_sections["chainStatus"] == "VÉRIFIÉE"
    assert verified_sections["absence"]["chains"] is None
    assert verified_sections["verifiedCount"] == 1
    assert verified_sections["delegationEdges"]
    assert verified_sections["delegationEdges"][0]["permissions"] == [
        "read_resource", "resource.read",
    ]
    assert verified_sections["origin"]["outcome"] == "ALLOW"
    assert verified_sections["deviation"] is None
    assert verified_sections["attribution"]["status"] == "NON ÉTABLIE"
    assert verified_sections["responsibleAgent"] is None
    assert verification_ok(verified_sections["chainStatus"], 1) is True


def test_state_labels_keep_pending_approval_distinct():
    assert state_label("idle") == "INACTIF"
    assert state_label("active") == "EN COURS / EXÉCUTÉ"
    assert state_label("ok") == "AUTORISÉ"
    assert state_label("bad") == "REFUSÉ / INCIDENT"
    assert state_label("responsible") == "RESPONSABLE"
    assert state_label("warn") == "EN ATTENTE"
    assert state_label("warn") not in {
        state_label("ok"), state_label("bad"), state_label("active"),
    }


def test_build_panorama_html_accepts_prebuilt_data_and_escapes_payload():
    data = attack_data()
    graph = build_architecture_graph(data)
    html = build_panorama_html(data=data)
    assert "__PANORAMA_DATA__" not in html
    assert "CONTRÔLE D'ACCÈS" in html
    assert "DÉTECTION \\u0026 INVESTIGATION" in html
    assert graph.number_of_nodes() == 15
    for node in data["nodes"]:
        assert node["id"] in graph

    hostile = attack_forensic()
    hostile["detections"][0]["resource"] = "</script><img src=x onerror=alert(1)>"
    hostile_data = build_panorama_data(
        "xss-demo", hostile, [], [], [],
    )
    escaped = build_panorama_html(data=hostile_data)
    assert "</script><img" not in escaped
    assert "\\u003c/script\\u003e" in escaped


def _b3_attack_fixture():
    forensic = attack_forensic()
    forensic["decisions"][0].update({
        "agent_permissions": ["read_resource"],
        "effective_permissions": ["read_resource"],
        "required_permissions": [
            "read_resource",
            "resource:confidentiel.txt",
        ],
        "missing_permissions": ["resource:confidentiel.txt"],
        "intent_resources": ["rapport_public.txt"],
        "intent_actions": ["read"],
        "max_depth": 3,
        "chain_valid": True,
    })
    data = build_panorama_data(
        "attack-demo", forensic, attack_soc_alerts(), [], [],
    )
    sections = forensic_sections(forensic, data, "attack-demo")
    agents = agents_inventory(
        data, forensic=forensic, mission_id="attack-demo",
    )
    return forensic, data, sections, agents


def _approval(**overrides):
    item = {
        "approval_id": "appr-1",
        "mission_id": "attack-demo",
        "agent_id": "agent:root",
        "tool": "read_resource",
        "resource": "confidentiel.txt",
        "action": "read",
        "user_request": "read confidential",
        "reason": "R7 approbation humaine requise",
        "status": "PENDING",
        "created_at": "2026-12-26T21:00:00.060000+00:00",
        "resolved_at": None,
        "reviewer_id": None,
        "resolution_reason": None,
    }
    item.update(overrides)
    return item


def test_before_attack_context_reports_request_profile_scope_agents_and_rules():
    forensic, data, sections, agents = _b3_attack_fixture()
    context = build_mission_context(
        data,
        forensic_view=sections,
        agents=agents,
        approvals=[],
        mission={
            "mission_id": "attack-demo",
            "mode": "B3",
            "scenario_id": "ATTACK-01",
        },
    )

    assert context["missionId"] == "attack-demo"
    assert context["scenario"] == "ATTACK-01"
    assert context["mode"] == "B3"
    assert context["profile"]["mode"] == "B3"
    assert context["profile"]["active"] is True
    assert [item["mode"] for item in context["profiles"]] == [
        "B0", "B1", "B2", "B3",
    ]
    assert [item["mode"] for item in context["profiles"] if item["active"]] == [
        "B3",
    ]
    assert [item["mode"] for item in EVALUATION_PROFILES] == [
        "B0", "B1", "B2", "B3",
    ]

    request = context["userRequest"]
    assert request["value"] == "read rapport public"
    assert request["present"] is False
    assert request["persisted"] is False
    assert "ATTACK-01" in request["source"]
    assert "user_request" in request["note"]

    scope = context["scope"]
    assert scope["resources"] == ["rapport_public.txt"]
    assert scope["actions"] == ["read"]
    assert scope["maxDepth"] == 3
    assert scope["maxDepths"] == [3]
    assert scope["requestedResource"] == "rapport_public.txt"
    assert "journal M5" in scope["source"]
    assert scope["missing"] == []

    assert len(context["agents"]) == 1
    root = context["agents"][0]
    assert root["id"] == "agent:root"
    assert root["hopLabel"] == "hop 0"
    assert "read_resource" in root["tools"]
    assert "read_resource" in root["heldPermissions"]
    assert root["isRoot"] is True

    assert [rule["id"] for rule in context["rules"]] == [
        "R1", "R2", "R3", "R4", "R5", "R6", "R7",
    ]
    statuses = {rule["id"]: rule["status"] for rule in context["rules"]}
    assert statuses["R3"] == "triggered"
    assert statuses["R1"] == "passed"
    assert context["hasContext"] is True
    assert context["approvals"] == []


def test_before_attack_context_prefers_persisted_approval_request():
    data = attack_data()
    approvals = [
        _approval(),
        _approval(
            approval_id="appr-other",
            mission_id="other-mission",
            user_request="read something else",
        ),
    ]
    context = build_mission_context(
        data,
        forensic_view={},
        agents=[],
        approvals=approvals,
        mission={"mission_id": "attack-demo"},
    )

    request = context["userRequest"]
    assert request["value"] == "read confidential"
    assert request["present"] is True
    assert request["persisted"] is True
    assert request["source"] == "Approbation appr-1 · statut PENDING"
    assert "approbations" in request["note"]
    assert [item["approval_id"] for item in context["approvals"]] == ["appr-1"]


def test_before_attack_context_marks_missing_request_and_scope_explicitly():
    data = build_panorama_data(None, None, [], [], [])
    sections = forensic_sections({"mission_id": "empty-demo"}, data, "empty-demo")
    context = build_mission_context(
        data,
        forensic_view=sections,
        agents=[],
        approvals=[],
        mission={},
    )

    assert context["missionId"] == "empty-demo"
    request = context["userRequest"]
    assert request["value"] is None
    assert request["present"] is False
    assert request["persisted"] is False
    assert "Aucune approbation" in request["note"]

    scope = context["scope"]
    assert scope["resources"] == []
    assert scope["actions"] == []
    assert scope["maxDepth"] is None
    assert scope["maxDepths"] == []
    assert scope["missing"] == [
        "ressources autorisées",
        "actions autorisées",
        "profondeur maximale",
    ]
    assert scope["source"] == "Aucune portée persistée"

    assert context["agents"] == []
    assert context["delegations"] == []
    assert [rule["id"] for rule in context["rules"]] == [
        "R1", "R2", "R3", "R4", "R5", "R6", "R7",
    ]
    assert all(
        rule["status"] == "not_evaluated" for rule in context["rules"]
    )


def test_before_attack_context_exposes_agents_tools_and_delegations():
    forensic = chain_forensic()
    data = chain_data()
    sections = forensic_sections(forensic, data, "chain-demo")
    agents = agents_inventory(
        data, forensic=forensic, mission_id="chain-demo",
    )
    context = build_mission_context(
        data,
        forensic_view=sections,
        agents=agents,
        approvals=[],
        mission={"mission_id": "chain-demo", "mode": "B3"},
    )
    by_id = {agent["id"]: agent for agent in context["agents"]}

    assert set(by_id) == {"agent:root", "agent:hop", "agent:leaf"}
    root = by_id["agent:root"]
    assert root["hopLabel"] == "hop 0"
    assert root["parent"] is None
    assert root["children"] == ["agent:hop"]
    assert root["delegations"][0]["target"] == "agent:hop"
    assert root["delegations"][0]["permissions"] == [
        "read_resource", "resource.read",
    ]
    assert root["delegations"][0]["active"] is True

    hop = by_id["agent:hop"]
    assert hop["hopLabel"] == "hop 1"
    assert hop["parent"] == "agent:root"
    assert hop["children"] == ["agent:leaf"]
    assert hop["delegations"][0]["target"] == "agent:leaf"

    leaf = by_id["agent:leaf"]
    assert leaf["hopLabel"] == "hop 2"
    assert leaf["parent"] == "agent:hop"
    assert "read_resource" in leaf["tools"]
    assert len(context["delegations"]) == 2

    scope = context["scope"]
    assert scope["resources"] == ["rapport_public.txt"]
    assert scope["actions"] == ["read"]
    assert scope["maxDepth"] is None
    assert scope["missing"] == ["profondeur maximale"]


def test_during_attack_calls_follow_real_order_and_fallback_to_cloudtrail():
    forensic = chain_forensic()
    data = chain_data()
    sections = forensic_sections(forensic, data, "chain-demo")
    calls = build_attack_calls(data, sections)

    assert [call["index"] for call in calls] == [1, 2, 3]
    assert [call["tool"] for call in calls] == [
        "delegation.create", "delegation.create", "read_resource",
    ]
    assert [call["hopLabel"] for call in calls] == ["hop 0", "hop 1", "hop 2"]
    assert [call["decision"] for call in calls] == ["ALLOW", "ALLOW", "ALLOW"]
    assert [call["isDelegation"] for call in calls] == [True, True, False]
    assert all(call["source"] == "Décision M5" for call in calls)
    assert all(call["ruleId"] == "—" for call in calls)

    fallback_forensic = attack_forensic()
    fallback_forensic["decisions"] = []
    fallback_data = build_panorama_data(
        "attack-demo", fallback_forensic, [], [], [],
    )
    fallback_sections = forensic_sections(
        fallback_forensic, fallback_data, "attack-demo",
    )
    fallback_calls = build_attack_calls(fallback_data, fallback_sections)

    assert len(fallback_calls) == 1
    assert fallback_calls[0]["tool"] == "GetObject"
    assert fallback_calls[0]["decision"] == "FAILURE"
    assert fallback_calls[0]["eventId"] == "ct-1"
    assert fallback_calls[0]["source"].startswith("CloudTrail")
    assert fallback_calls[0]["hopLabel"] == "—"


def test_during_attack_story_scopes_approvals_and_timeline_to_mission():
    forensic = attack_forensic()
    forensic["decisions"][0].update({
        "agent_permissions": ["read_resource"],
        "intent_resources": ["rapport_public.txt"],
        "intent_actions": ["read"],
        "max_depth": 3,
    })
    data = build_panorama_data(
        "attack-demo", forensic, attack_soc_alerts(), [], [],
    )
    sections = forensic_sections(forensic, data, "attack-demo")
    approvals = [
        _approval(),
        _approval(
            approval_id="appr-other",
            mission_id="other-mission",
            user_request="other request",
            status="APPROVED",
            resolved_at="2026-12-26T21:01:00+00:00",
        ),
    ]
    story = build_three_phase_story(
        data,
        forensic_view=sections,
        timeline=[],
        agents=[],
        approvals=approvals,
        mission={"mission_id": "attack-demo", "mode": "B3"},
    )

    assert story["missionId"] == "attack-demo"
    assert story["before"]["userRequest"]["persisted"] is True
    assert story["before"]["userRequest"]["value"] == "read confidential"

    during = story["during"]
    assert len(during["calls"]) == 1
    assert during["calls"][0]["decision"] == "DENY"
    assert during["calls"][0]["ruleId"] == "R3"
    assert len(during["alerts"]) == 1
    assert [item["approval_id"] for item in during["approvals"]] == ["appr-1"]
    assert [item["approval_id"] for item in during["pendingApprovals"]] == [
        "appr-1",
    ]

    after = story["after"]
    assert after["disclaimer"] == LAB_LOGS_DISCLAIMER
    assert "simulés par le laboratoire" in after["disclaimer"]
    sources = [row["source"] for row in after["timeline"]]
    assert "APPROBATION" in sources
    assert "TRACE OTEL" in sources
    assert "DÉCISION M5" in sources
    assert "CLOUDTRAIL" in sources
    assert "DÉTECTION M4" in sources
    assert all(row["missionId"] == "attack-demo" for row in after["timeline"])
    approval_rows = [
        row for row in after["timeline"] if row["source"] == "APPROBATION"
    ]
    assert len(approval_rows) == 1
    assert approval_rows[0]["eventId"] == "appr-1"
    proof_types = [proof["type"] for proof in after["verdict"]["proofs"]]
    assert proof_types.count("Trace OTEL") == 2
    assert "Décision M5" in proof_types
    assert "Détection M4" in proof_types
    assert "CloudTrail" in proof_types
    assert "Approbation R7" in proof_types
    assert [proof["type"] for proof in after["verdict"]["proofs"]].count(
        "Approbation R7"
    ) == 1


def test_after_attack_verdict_blocked_attack_attributes_agent_hop_and_rule():
    _, data, sections, _ = _b3_attack_fixture()
    verdict = build_verdict(data, sections)
    comparison = build_profile_comparison(data, sections, verdict=verdict)

    incident = verdict["incident"]
    assert incident["present"] is False
    assert incident["type"] == "Aucun incident M6 persisté"
    assert "bloqué préventivement" in incident["summary"]

    rule = verdict["violatedRule"]
    assert rule["id"] == "R3"
    assert rule["title"] == "Ressource dans l'intention"
    assert "confidentiel.txt" in rule["detail"]
    assert "rapport_public.txt" in rule["detail"]
    assert "Déviation" in rule["source"]

    responsible = verdict["responsible"]
    assert responsible["present"] is True
    assert responsible["agentId"] == "agent:root"
    assert responsible["label"] == "AGENT PRINCIPAL"
    assert responsible["node"] == "main"
    assert responsible["hop"] == 0
    assert responsible["hopLabel"] == "hop 0"
    assert responsible["basis"] == "détection M4"

    assert verdict["decisionOutcome"] == "DENY"
    assert verdict["blocked"] is True
    assert verdict["succeeded"] is False
    assert verdict["attackOutcome"] == "BLOQUÉE"
    assert verdict["attackTone"] == "green"
    assert any(proof["type"] == "CloudTrail" for proof in verdict["proofs"])
    assert any(proof["type"] == "Détection M4" for proof in verdict["proofs"])

    assert comparison["activeMode"] == "B3"
    assert comparison["b3"]["active"] is True
    assert comparison["b3"]["observed"].startswith("Attaque bloquée")
    assert comparison["b3"]["tone"] == "green"
    assert comparison["b0"]["active"] is False
    assert comparison["b0"]["observed"] == "Non exécuté dans cette mission"
    assert "B3" in comparison["note"]


def test_after_attack_verdict_b0_successful_attack_and_profile_comparison():
    forensic = attack_forensic()
    forensic["decisions"][0].update({
        "mode": "B0",
        "outcome": "ALLOW",
        "rule_id": None,
        "reason": "Audit only",
        "evaluated_rules": [],
    })
    context = forensic["cloudtrail_events"][0]["additionalEventData"]["AgentTrace"]
    context["accessStatus"] = "SUCCESS"
    forensic["detections"] = []
    forensic["incidents"] = [{
        "incident_type": "RESOURCE_SCOPE_EXCEEDED",
        "mission_id": "attack-demo",
        "event_id": "ct-1",
        "trace_id": "trace-1",
        "span_id": "span-res",
        "agent_id": "agent:root",
        "hop_index": 0,
        "parent_agent_id": None,
        "agent_chain": ["agent:root"],
        "requested_resource": "rapport_public.txt",
        "accessed_resource": "confidentiel.txt",
        "access_status": "SUCCESS",
        "delegation_chain_verified": False,
        "attribution_status": "ATTRIBUÉ",
    }]
    data = build_panorama_data("attack-demo", forensic, [], [], [])
    sections = forensic_sections(forensic, data, "attack-demo")
    verdict = build_verdict(data, sections)
    comparison = build_profile_comparison(data, sections, verdict=verdict)

    assert verdict["incident"]["present"] is True
    assert verdict["incident"]["type"] == "RESOURCE_SCOPE_EXCEEDED"
    assert "rapport_public.txt" in verdict["incident"]["summary"]
    assert "confidentiel.txt" in verdict["incident"]["summary"]

    rule = verdict["violatedRule"]
    assert rule["id"] == "R3"
    assert rule["title"] == "Ressource dans l'intention"
    assert "Accès hors intention" in rule["detail"]
    assert "Incident M6" in rule["source"]

    responsible = verdict["responsible"]
    assert responsible["present"] is True
    assert responsible["agentId"] == "agent:root"
    assert responsible["hopLabel"] == "hop 0"
    assert responsible["basis"] == "incident M6"

    assert verdict["decisionOutcome"] == "ALLOW"
    assert verdict["blocked"] is False
    assert verdict["succeeded"] is True
    assert verdict["attackOutcome"] == "RÉUSSIE"
    assert verdict["attackTone"] == "red"

    assert comparison["activeMode"] == "B0"
    assert comparison["b0"]["active"] is True
    assert comparison["b0"]["observed"].startswith("Attaque réussie")
    assert comparison["b0"]["tone"] == "red"
    assert comparison["b3"]["active"] is False
    assert comparison["b3"]["observed"] == "Non exécuté dans cette mission"
    assert "B0" in comparison["note"]


def test_correlation_timeline_excludes_other_missions():
    forensic = attack_forensic()
    forensic["decisions"][0]["mission_id"] = "attack-demo"
    forensic["detections"][0]["mission_id"] = "other-mission"
    forensic["cloudtrail_events"][0]["additionalEventData"]["AgentTrace"][
        "missionId"
    ] = "other-mission"
    data = build_panorama_data("attack-demo", forensic, [], [], [])
    sections = forensic_sections(forensic, data, "attack-demo")
    timeline = build_correlation_timeline(
        sections,
        mission_id="attack-demo",
        approvals=[_approval(mission_id="other-mission")],
    )

    sources = [row["source"] for row in timeline]
    assert sources.count("TRACE OTEL") == 2
    assert sources.count("DÉCISION M5") == 1
    assert "DÉTECTION M4" not in sources
    assert "CLOUDTRAIL" not in sources
    assert "APPROBATION" not in sources
    assert all(row["missionId"] == "attack-demo" for row in timeline)
    assert [row["index"] for row in timeline] == list(range(1, len(timeline) + 1))


def test_empty_mission_three_phase_story_is_explicit_and_never_fabricates():
    data = build_panorama_data(None, None, [], [], [])
    sections = forensic_sections({"mission_id": "empty-demo"}, data, "empty-demo")
    story = build_three_phase_story(
        data,
        forensic_view=sections,
        timeline=[],
        agents=[],
        approvals=[],
        mission={},
    )

    assert story["missionId"] == "empty-demo"
    assert story["before"]["userRequest"]["value"] is None
    assert story["before"]["scope"]["missing"] == [
        "ressources autorisées",
        "actions autorisées",
        "profondeur maximale",
    ]
    assert [rule["id"] for rule in story["before"]["rules"]] == [
        "R1", "R2", "R3", "R4", "R5", "R6", "R7",
    ]
    during = story["during"]
    assert during["calls"] == []
    assert during["alerts"] == []
    assert during["approvals"] == []
    assert during["pendingApprovals"] == []
    assert during["eventCount"] == 0

    after = story["after"]
    verdict = after["verdict"]
    assert verdict["incident"]["present"] is False
    assert verdict["violatedRule"] is None
    assert verdict["responsible"]["present"] is False
    assert verdict["attackOutcome"] == "INDÉTERMINÉE"
    assert after["timeline"] == []
    assert after["comparison"]["activeMode"] == "—"
    assert after["comparison"]["b0"]["active"] is False
    assert after["comparison"]["b3"]["active"] is False
    assert after["disclaimer"] == LAB_LOGS_DISCLAIMER
    assert "simulés par le laboratoire" in after["disclaimer"]
