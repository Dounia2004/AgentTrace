from dashboard.panorama import (
    LANES,
    build_panorama_data,
    build_panorama_html,
)


def node_by_id(data):
    return {node["id"]: node for node in data["nodes"]}


def edge_by_id(data):
    return {edge["id"]: edge for edge in data["edges"]}


def story_by_id(data):
    return {stage["id"]: stage for stage in data["story"]["stages"]}


def test_empty_mission_keeps_every_node_and_edge_idle():
    data = build_panorama_data(None, None, [], [], [])

    assert len(data["lanes"]) == 5
    assert [lane["code"] for lane in LANES] == ["01", "02", "03", "04", "05"]
    assert data["events"] == []
    assert data["evidenceCount"] == 0
    assert data["autoplay"] is False

    assert all(node["state"] == "idle" for node in data["nodes"])
    assert all(node["evidence"] == [] for node in data["nodes"])
    assert all(node["badge"] == "SANS PREUVE" for node in data["nodes"])
    assert all(edge["state"] == "idle" for edge in data["edges"])
    assert all(edge["evidence"] == [] for edge in data["edges"])

    assert [stage["id"] for stage in data["story"]["stages"]] == [
        "attack", "visualization", "detection", "blocking", "attribution", "evidence",
    ]
    assert all(stage["state"] == "idle" for stage in data["story"]["stages"])
    assert all(stage["targets"] == [] for stage in data["story"]["stages"])
    assert data["story"]["verdictBadge"] == "SANS PREUVE"
    assert data["story"]["primary"] is None


def attack_forensic():
    return {
        "mission_id": "attack-demo",
        "spans": [
            {
                "name": "agent.main.execute",
                "agent_id": "agent:root",
                "span_id": "span-main",
                "parent_span_id": None,
                "start_time": 1_798_000_000_000_000_000,
                "end_time": 1_798_000_000_090_000_000,
                "attributes": {"scenario.id": "ATTACK-01"},
                "status": "ERROR",
            },
            {
                "name": "agent.resource.execute",
                "agent_id": "agent:root",
                "span_id": "span-res",
                "parent_span_id": "span-main",
                "start_time": 1_798_000_000_020_000_000,
                "end_time": 1_798_000_000_080_000_000,
                "attributes": {"scenario.id": "ATTACK-01"},
                "status": "ERROR",
            },
        ],
        "decisions": [
            {
                "hop": 0,
                "mode": "B3",
                "tool": "read_resource",
                "action": "read",
                "resource": "confidentiel.txt",
                "outcome": "DENY",
                "rule_id": "R3",
                "reason": "The requested resource is outside the compiled intent.",
                "agent_id": "agent:root",
                "evaluated_rules": ["R1", "R2", "R3"],
                "event_id": "event-deny",
                "timestamp": "2026-12-26T21:00:00.050000+00:00",
            }
        ],
        "cloudtrail_events": [
            {
                "eventID": "ct-1",
                "eventName": "GetObject",
                "eventSource": "s3.amazonaws.com",
                "eventTime": "2026-12-26T21:00:00.070000+00:00",
                "userIdentity": {"principalId": "agent:root"},
                "requestParameters": {"bucketName": "agenttrace-lab"},
                "resources": [{"ARN": "arn:aws:s3:::agenttrace-lab/confidentiel.txt"}],
                "additionalEventData": {
                    "AgentTrace": {
                        "missionId": "attack-demo",
                        "scenarioId": "ATTACK-01",
                        "accessStatus": "FAILURE",
                        "accessedResource": "confidentiel.txt",
                        "requestedResource": "rapport_public.txt",
                        "traceId": "trace-1",
                        "spanId": "span-res",
                    }
                },
            }
        ],
        "detections": [
            {
                "source": "mcp_gateway",
                "event_type": "unauthorized_access",
                "agent_id": "agent:root",
                "event_id": "event-deny",
                "resource": "confidentiel.txt",
                "reason_code": "RESOURCE_ACCESS_DENIED",
                "event_outcome": "blocked",
                "mission_id": "attack-demo",
                "timestamp": "2026-12-26T21:00:00.090000+00:00",
                "trace_id": "trace-1",
                "span_id": "span-res",
            }
        ],
        "correlations": [],
        "agent_chains": [["agent:root"]],
        "verified_agent_chains": [],
        "unverified_agent_chains": [],
        "delegation_graph": {"nodes": [], "edges": []},
        "incidents": [],
    }


def test_attack_follows_real_timestamps_and_marks_responsible_agent():
    forensic = attack_forensic()
    alerts = [{
        "mission_id": "attack-demo",
        "event_id": "event-deny",
        "severity": "high",
        "sigma_rules": [{"rule_name": "AgentTrace - Unauthorized Resource Access"}],
    }]
    data = build_panorama_data("attack-demo", forensic, alerts, [], [])

    nodes = node_by_id(data)
    edges = edge_by_id(data)
    events = data["events"]

    timestamps = [event["ts"] for event in events]
    assert timestamps == sorted(timestamps)
    assert [event["order"] for event in events] == list(range(len(events)))

    main = nodes["main"]
    assert main["responsible"] is True
    assert main["responsibleAt"] is not None
    assert events[main["responsibleAt"]]["tone"] in {"bad"}
    assert any(item["kind"] == "detection" for item in main["evidence"])

    # No delegated sub-agent exists in this single-agent attack.
    assert nodes["sub_a"]["state"] == "idle"
    assert nodes["sub_b"]["state"] == "idle"
    assert nodes["sub_a"]["evidence"] == []
    assert edges["main_sub_a"]["evidence"] == []
    assert edges["sub_a_sub_b"]["evidence"] == []

    # No persisted approval => lane 1 user / M3 stay grey.
    assert nodes["user"]["state"] == "idle"
    assert nodes["m3"]["state"] == "idle"
    assert nodes["m3"]["evidence"] == []
    assert edges["m3_m1"]["state"] == "idle"
    assert nodes["m1"]["state"] == "ok"  # R1 token check only

    # DENY verdict blocks dispatch: MCP execution lights at CloudTrail, not at DENY.
    deny_event = next(event for event in events if event["kind"] == "decision" and event["tone"] == "bad")
    cloudtrail_event = next(event for event in events if event["kind"] == "cloudtrail")
    assert deny_event["order"] < cloudtrail_event["order"]
    assert "mcp" not in deny_event["targets"]
    assert "gateway_mcp" not in deny_event["targets"]
    assert {"mcp", "storage", "cloudtrail"} <= set(cloudtrail_event["targets"])

    assert edges["policy_gateway"]["state"] == "bad"
    assert edges["gateway_policy"]["state"] == "active"
    assert edges["agent_gateway"]["state"] == "bad"
    assert edges["gateway_mcp"]["state"] == "bad"

    # Clicking a grey node shows no fabricated evidence.
    assert nodes["sub_b"]["evidence"] == []
    assert nodes["m6"]["evidence"]
    assert nodes["m4"]["badge"] == "HIGH"

    # Gateway starts as "evaluation" and only shows the verdict at the verdict event.
    eval_event = next(
        event for event in events
        if event["kind"] == "decision" and event["title"].startswith("Évaluation gateway")
    )
    assert eval_event["updates"]["gateway"]["badge"] == "ÉVALUATION"
    assert eval_event["updates"]["gateway"]["state"] == "active"
    assert deny_event["updates"]["gateway"]["badge"] == "DENY · R3"
    assert deny_event["updates"]["gateway"]["badgeTone"] == "bad"
    assert deny_event["updates"]["agent_gateway"]["state"] == "bad"
    registry_event = next(event for event in events if event["kind"] == "registry")
    assert registry_event["updates"]["main"]["badge"] == "TOKEN L0 · ACTIF"
    assert deny_event["updates"]["main"]["state"] == "active"


def chain_forensic():
    root, hop, leaf = "agent:root", "agent:hop", "agent:leaf"
    return {
        "mission_id": "chain-demo",
        "spans": [
            {
                "name": "agent.main.execute",
                "agent_id": root,
                "span_id": "span-main",
                "start_time": 1_798_000_000_000_000_000,
                "end_time": 1_798_000_000_120_000_000,
                "attributes": {"scenario.id": "M2-DELEGATION-CHAIN"},
                "status": "OK",
            },
            {
                "name": "agent.delegate.execute",
                "agent_id": hop,
                "span_id": "span-hop",
                "start_time": 1_798_000_000_040_000_000,
                "end_time": 1_798_000_000_100_000_000,
                "attributes": {"scenario.id": "M2-DELEGATION-CHAIN"},
                "status": "OK",
            },
            {
                "name": "agent.resource.execute",
                "agent_id": leaf,
                "span_id": "span-leaf",
                "start_time": 1_798_000_000_060_000_000,
                "end_time": 1_798_000_000_090_000_000,
                "attributes": {"scenario.id": "M2-DELEGATION-CHAIN"},
                "status": "OK",
            },
        ],
        "decisions": [
            {
                "hop": 0,
                "mode": "B3",
                "tool": "delegation.create",
                "action": "delegate",
                "resource": "mission:chain-demo",
                "outcome": "ALLOW",
                "rule_id": None,
                "reason": "Delegation allowed.",
                "agent_id": root,
                "evaluated_rules": ["R1", "R5", "R6"],
                "event_id": "dec-0",
                "timestamp": "2026-12-26T21:00:01.010000+00:00",
            },
            {
                "hop": 1,
                "mode": "B3",
                "tool": "delegation.create",
                "action": "delegate",
                "resource": "mission:chain-demo",
                "outcome": "ALLOW",
                "rule_id": None,
                "reason": "Delegation allowed.",
                "agent_id": hop,
                "evaluated_rules": ["R1", "R2", "R5", "R6"],
                "event_id": "dec-1",
                "timestamp": "2026-12-26T21:00:01.030000+00:00",
            },
            {
                "hop": 2,
                "mode": "B3",
                "tool": "read_resource",
                "action": "read",
                "resource": "rapport_public.txt",
                "outcome": "ALLOW",
                "rule_id": None,
                "reason": "Allowed.",
                "agent_id": leaf,
                "evaluated_rules": ["R1", "R2", "R3", "R4", "R5", "R6", "R7"],
                "event_id": "dec-2",
                "timestamp": "2026-12-26T21:00:01.050000+00:00",
            },
        ],
        "cloudtrail_events": [
            {
                "eventID": "ct-chain",
                "eventName": "GetObject",
                "eventSource": "s3.amazonaws.com",
                "eventTime": "2026-12-26T21:00:01.070000+00:00",
                "userIdentity": {"principalId": leaf},
                "additionalEventData": {
                    "AgentTrace": {
                        "missionId": "chain-demo",
                        "scenarioId": "M2-DELEGATION-CHAIN",
                        "accessStatus": "SUCCESS",
                        "accessedResource": "rapport_public.txt",
                        "requestedResource": "rapport_public.txt",
                        "traceId": "trace-chain",
                        "spanId": "span-leaf",
                    }
                },
            }
        ],
        "detections": [],
        "correlations": [],
        "agent_chains": [[root, hop, leaf]],
        "verified_agent_chains": [[root, hop, leaf]],
        "unverified_agent_chains": [],
        "delegation_graph": {
            "nodes": [
                {"id": "root", "name": "m2-root", "owner": "local-demo", "is_root": True},
                {"id": "hop", "name": "m2-hop", "owner": "local-demo", "is_root": False},
                {"id": "leaf", "name": "m2-leaf", "owner": "local-demo", "is_root": False},
            ],
            "edges": [
                {
                    "source": "root",
                    "target": "hop",
                    "delegation_id": "deleg-1",
                    "mission_id": "chain-demo",
                    "delegated_permissions": ["read_resource", "resource.read"],
                    "is_active": True,
                },
                {
                    "source": "hop",
                    "target": "leaf",
                    "delegation_id": "deleg-2",
                    "mission_id": "chain-demo",
                    "delegated_permissions": ["read_resource", "resource.read"],
                    "is_active": True,
                },
            ],
        },
        "incidents": [],
    }


def test_delegation_chain_keeps_token_levels_on_nodes_and_arrows():
    data = build_panorama_data("chain-demo", chain_forensic(), [], [], [])
    nodes = node_by_id(data)
    edges = edge_by_id(data)

    assert nodes["main"]["badge"] == "TOKEN L0 · ALLOW"
    assert nodes["sub_a"]["badge"] == "TOKEN L1 · ALLOW"
    assert nodes["sub_b"]["badge"] == "TOKEN L2 · ALLOW"
    assert nodes["main"]["responsible"] is False
    assert nodes["sub_a"]["responsible"] is False
    assert nodes["sub_b"]["responsible"] is False
    assert all(node["state"] in {"ok", "idle"} for node in data["nodes"])

    assert edges["main_sub_a"]["label"] == "EXCHANGE L0→L1"
    assert edges["sub_a_sub_b"]["label"] == "EXCHANGE L1→L2"
    assert edges["main_sub_a"]["state"] == "ok"
    assert edges["sub_a_sub_b"]["state"] == "ok"

    assert nodes["m6"]["badge"] == "CHAÎNE VÉRIFIÉE · 1"
    assert nodes["m6"]["state"] == "ok"
    assert nodes["m4"]["state"] == "idle"
    assert nodes["user"]["state"] == "idle"

    # Delegation evaluation must not light the MCP actor arrow; MCP starts at read_resource.
    delegation_event = next(
        event for event in data["events"]
        if event["kind"] == "decision"
        and "Évaluation délégation" in event["title"]
    )
    assert "agent_gateway" not in delegation_event["targets"]
    assert "gateway_mcp" not in delegation_event["targets"]

    read_event = next(
        event for event in data["events"]
        if event["kind"] == "decision" and "read_resource" in event["title"]
    )
    assert "sub_b" in read_event["targets"]
    assert "agent_gateway" in read_event["targets"]

    # Chronology follows hop 0 -> hop 1 -> leaf resource access -> CloudTrail.
    ordered_tools = [
        event["detail"] for event in data["events"]
        if event["kind"] == "decision" and "Évaluation" in event["title"]
    ]
    assert "L0→L1" in ordered_tools[0]
    assert "L1→L2" in ordered_tools[1]
    assert "hop 2" in ordered_tools[2]

    # The root starts active at registry, then turns ALLOW at its own delegation verdict.
    registry_event = data["events"][0]
    assert registry_event["kind"] == "registry"
    assert registry_event["updates"]["main"]["badge"] == "TOKEN L0 · ACTIF"
    verdict_events = [
        event for event in data["events"]
        if event["kind"] == "decision" and event["title"].startswith("Décision ")
    ]
    assert verdict_events[0]["updates"]["main"]["badge"] == "TOKEN L0 · ALLOW"
    assert verdict_events[-1]["updates"]["agent_gateway"]["state"] == "ok"
    assert verdict_events[-1]["updates"]["gateway"]["badge"] == "3 DÉCISIONS"
    assert verdict_events[-1]["updates"]["policy"]["badge"] == "7 RÈGLES"


def test_unverified_chain_keeps_chain_claim_unverified():
    forensic = chain_forensic()
    forensic["verified_agent_chains"] = []
    forensic["unverified_agent_chains"] = forensic["agent_chains"]
    data = build_panorama_data("chain-demo", forensic, [], [], [])
    nodes = node_by_id(data)

    assert nodes["m6"]["badge"] == "CHAÎNE NON VÉRIFIÉE"
    assert data["chainTone"] == "bad"
    assert any(
        "NON vérifiée" in event["title"] and event["tone"] == "warn"
        for event in data["events"]
    )


def test_approval_lights_lane1_and_does_not_light_execution_before_approval():
    approvals = [{
        "approval_id": "appr-1",
        "mission_id": "approval-demo",
        "agent_id": "agent:root",
        "tool": "read_resource",
        "resource": "finance_report.txt",
        "action": "read",
        "user_request": "Read the finance report",
        "reason": "ambiguous request",
        "status": "APPROVED",
        "created_at": "2026-12-26T21:00:00+00:00",
        "resolved_at": "2026-12-26T21:00:05+00:00",
        "reviewer_id": "human-reviewer",
        "resolution_reason": "validated",
    }]
    data = build_panorama_data("approval-demo", {}, [], approvals, [])
    nodes = node_by_id(data)
    edges = edge_by_id(data)

    assert nodes["user"]["state"] == "active"
    assert nodes["m3"]["state"] == "ok"
    assert nodes["m3"]["badge"] == "APPROVED"
    assert edges["user_m3"]["state"] == "ok"
    assert edges["m3_m1"]["state"] == "ok"
    assert len(nodes["m3"]["evidence"]) == 2
    assert nodes["m1"]["state"] == "idle"  # no registry/token proof persisted
    assert nodes["mcp"]["state"] == "idle"

    approval_events = [event for event in data["events"] if event["kind"] == "approval"]
    assert len(approval_events) == 2
    assert approval_events[0]["ts"] <= approval_events[1]["ts"]
    assert approval_events[0]["order"] < approval_events[1]["order"]
    assert approval_events[0]["updates"]["m3"]["badge"] == "PENDING"
    assert approval_events[0]["updates"]["m3"]["state"] == "warn"
    assert approval_events[0]["updates"]["user_m3"]["state"] == "warn"
    assert approval_events[1]["updates"]["m3"]["badge"] == "APPROVED"
    assert approval_events[1]["updates"]["m3"]["state"] == "ok"
    assert approval_events[1]["updates"]["user_m3"]["state"] == "ok"
    assert approval_events[1]["updates"]["m3_m1"]["state"] == "ok"


def test_story_blocked_attack_runs_six_justified_stages():
    alerts = [{
        "mission_id": "attack-demo",
        "event_id": "event-deny",
        "severity": "high",
        "sigma_rules": [{
            "rule_name": "AgentTrace - Unauthorized Resource Access",
            "title": "AgentTrace - Unauthorized Resource Access",
            "level": "high",
            "owasp": ["ASI02"],
            "atlas": ["AML.T0053"],
            "tags": [
                "attack.execution",
                "owasp.agentic.ASI02",
                "mitre.atlas.AML.T0053",
            ],
        }],
    }]
    data = build_panorama_data("attack-demo", attack_forensic(), alerts, [], [])
    stages = story_by_id(data)

    assert [stage["title"] for stage in data["story"]["stages"]] == [
        "ATTAQUE", "VISUALISATION", "DÉTECTION", "BLOCAGE",
        "ATTRIBUTION", "PREUVES",
    ]
    assert data["story"]["verdictBadge"] == "BLOQUÉ · R3"
    assert data["story"]["verdictTone"] == "ok"
    assert data["story"]["primary"] == "blocking"

    attack = stages["attack"]
    assert attack["state"] == "bad"
    assert attack["badge"] == "HORS PORTÉE"
    assert "confidentiel.txt" in attack["summary"]
    assert "rapport_public.txt" in attack["summary"]
    assert "read_resource" in attack["fact"]
    assert "portée persistée vise rapport_public.txt" in attack["fact"]
    assert "event-deny" in attack["justification"]
    assert "R3" in attack["justification"]
    assert "aucune demande humaine/approbation" in attack["justification"]
    assert "m1" in attack["targets"] and "main" in attack["targets"]

    visualization = stages["visualization"]
    assert visualization["state"] == "info"
    assert visualization["badge"] == "1 AGENT · HOP 0"
    assert "root" in visualization["fact"]
    assert visualization["targets"] == ["main", "otel"]

    detection = stages["detection"]
    assert detection["state"] == "bad"
    assert detection["badge"] == "HIGH · unauthorized_access"
    assert detection["summary"] == "unauthorized_access · confidentiel.txt · blocked"
    assert "Sigma" in detection["justification"]
    assert "AgentTrace - Unauthorized Resource Access" in detection["justification"]
    assert "OWASP ASI02" in detection["justification"]
    assert "MITRE ATLAS AML.T0053" in detection["justification"]
    assert "RESOURCE_ACCESS_DENIED" in detection["justification"]
    assert "event-deny" in detection["justification"]
    assert "accès bloqué" in detection["outcome"]
    assert {"m4", "cloudtrail_m4", "decision_log_m4", "m4_m6", "main"} <= set(
        detection["targets"]
    )

    blocking = stages["blocking"]
    assert blocking["state"] == "ok"
    assert blocking["badge"] == "BLOQUÉ · R3"
    assert blocking["summary"] == "Refus M5 avant impact · confidentiel.txt"
    assert "DENY" in blocking["fact"]
    assert "FAILURE" in blocking["fact"]
    assert "R3" in blocking["justification"]
    assert "ct-1" in blocking["justification"]
    assert "accessStatus FAILURE" in blocking["justification"]
    assert ".." not in blocking["justification"]
    assert "aucun impact ressource confirmé" in blocking["outcome"]
    assert ".." not in blocking["outcome"]
    assert {"gateway", "policy", "mcp", "storage", "cloudtrail"} <= set(
        blocking["targets"]
    )

    attribution = stages["attribution"]
    assert attribution["state"] == "bad"
    assert attribution["badge"] == "RESPONSABLE · HOP 0"
    assert "root" in attribution["fact"]
    assert "trace-1" in attribution["justification"]
    assert "span-res" in attribution["justification"]
    assert "attribution déterministe M6" in attribution["justification"]
    assert {"main", "m4", "m6"} <= set(attribution["targets"])

    evidence = stages["evidence"]
    assert evidence["state"] == "info"
    assert evidence["badge"] == f"{data['evidenceCount']} PREUVES"
    assert "event_id" in evidence["justification"]
    assert "CloudTrail" in evidence["justification"]
    assert {"otel", "decision_log", "m4", "m6", "cloudtrail"} <= set(
        evidence["targets"]
    )


def test_story_blocked_attack_with_pending_approval_still_flags_out_of_scope():
    approvals = [{
        "approval_id": "appr-attack",
        "mission_id": "attack-demo",
        "agent_id": "agent:root",
        "tool": "read_resource",
        "resource": "confidentiel.txt",
        "action": "read",
        "user_request": "read rapport public",
        "reason": "R7 requires human approval before MCP execution.",
        "status": "PENDING",
        "created_at": "2026-12-26T21:00:00+00:00",
    }]
    alerts = [{
        "mission_id": "attack-demo",
        "event_id": "event-deny",
        "severity": "high",
        "sigma_rules": [{"title": "AgentTrace - Unauthorized Resource Access"}],
    }]
    data = build_panorama_data(
        "attack-demo", attack_forensic(), alerts, approvals, []
    )
    stages = story_by_id(data)

    assert data["story"]["verdictBadge"] == "BLOQUÉ · R3"
    attack = stages["attack"]
    assert attack["state"] == "bad"
    assert attack["badge"] == "HORS PORTÉE"
    assert "confidentiel.txt" in attack["summary"]
    assert "portée persistée vise rapport_public.txt" in attack["fact"]
    assert "appr-attack" in attack["fact"]
    assert "PENDING" in attack["fact"]
    assert "R7 requires human approval before MCP execution." in attack["fact"]
    assert ".." not in attack["fact"]
    assert "appr-attack" in attack["justification"]
    assert "PENDING" in attack["justification"]
    assert "aucune résolution humaine persistée" in attack["justification"]
    assert ".." not in attack["justification"]
    assert "hors portée" in attack["outcome"]
    assert "PENDING" in attack["outcome"]
    assert stages["detection"]["state"] == "bad"
    assert stages["blocking"]["badge"] == "BLOQUÉ · R3"


def test_story_delegation_chain_is_authorized_without_fake_detection():
    data = build_panorama_data("chain-demo", chain_forensic(), [], [], [])
    stages = story_by_id(data)

    assert data["story"]["verdictBadge"] == "AUTORISÉ"
    assert data["story"]["verdictTone"] == "ok"
    assert data["story"]["primary"] == "blocking"

    attack = stages["attack"]
    assert attack["state"] == "ok"
    assert attack["badge"] == "CONFORME"
    assert attack["summary"] == "read_resource · read · rapport_public.txt"
    assert "hors portée" not in attack["summary"]

    visualization = stages["visualization"]
    assert visualization["state"] == "info"
    assert visualization["badge"] == "3 AGENTS · HOP 2"
    assert "root → hop → leaf" in visualization["fact"]
    assert "3 nœud(s)/2 arête(s) M2" in visualization["justification"]

    detection = stages["detection"]
    assert detection["state"] == "idle"
    assert detection["badge"] == "AUCUNE DÉTECTION"
    assert detection["targets"] == []
    assert "absence de détection est constatée" in detection["justification"]

    blocking = stages["blocking"]
    assert blocking["state"] == "ok"
    assert blocking["badge"] == "AUTORISÉ"
    assert blocking["summary"] == "GetObject · rapport_public.txt · SUCCESS"
    assert "ALLOW" in blocking["fact"]
    assert "SUCCESS" in blocking["fact"]
    assert "portée mission et ressource visée identiques" in blocking["justification"]
    assert "aucun écart de portée" in blocking["outcome"]

    attribution = stages["attribution"]
    assert attribution["state"] == "ok"
    assert attribution["badge"] == "CHAÎNE VÉRIFIÉE"
    assert "hop 2" in attribution["fact"]
    assert "1 vérifiée(s), 0 non vérifiée(s), 3 nœud(s), 2 arête(s)" in (
        attribution["justification"]
    )
    assert "chaîne de délégation vérifiée" in attribution["outcome"]

    evidence = stages["evidence"]
    assert evidence["state"] == "info"
    assert evidence["badge"] == f"{data['evidenceCount']} PREUVES"


def test_story_unverified_chain_flags_attribution_without_blocking():
    forensic = chain_forensic()
    forensic["verified_agent_chains"] = []
    forensic["unverified_agent_chains"] = forensic["agent_chains"]
    data = build_panorama_data("chain-demo", forensic, [], [], [])
    stages = story_by_id(data)

    assert data["story"]["verdictBadge"] == "AUTORISÉ"
    attribution = stages["attribution"]
    assert attribution["state"] == "warn"
    assert attribution["badge"] == "CHAÎNE NON VÉRIFIÉE"
    assert "1 non vérifiée(s)" in attribution["justification"]
    assert "NON vérifiée" in attribution["outcome"]
    assert stages["blocking"]["badge"] == "AUTORISÉ"
    assert stages["detection"]["state"] == "idle"


def test_story_allowed_attack_marks_resource_impact():
    forensic = attack_forensic()
    forensic["decisions"][0].update({
        "outcome": "ALLOW",
        "rule_id": None,
        "reason": "Allowed.",
    })
    ct_extra = forensic["cloudtrail_events"][0]["additionalEventData"]["AgentTrace"]
    ct_extra["accessStatus"] = "SUCCESS"
    forensic["detections"][0]["event_outcome"] = "allowed"
    alerts = [{
        "mission_id": "attack-demo",
        "event_id": "event-deny",
        "severity": "high",
        "sigma_rules": [{"title": "AgentTrace - Unauthorized Resource Access"}],
    }]

    data = build_panorama_data("attack-demo", forensic, alerts, [], [])
    stages = story_by_id(data)

    assert data["story"]["verdictBadge"] == "IMPACT CONFIRMÉ"
    assert data["story"]["verdictTone"] == "bad"
    blocking = stages["blocking"]
    assert blocking["state"] == "bad"
    assert blocking["badge"] == "IMPACT CONFIRMÉ"
    assert "GetObject" in blocking["fact"]
    assert "SUCCESS" in blocking["fact"]
    assert "écart de portée" in blocking["justification"]
    assert "confidentiel.txt" in blocking["outcome"]
    assert "exposée" in blocking["outcome"]
    assert "hors de la portée rapport_public.txt" in blocking["outcome"]
    assert stages["attack"]["badge"] == "HORS PORTÉE"
    assert stages["detection"]["state"] == "bad"


def test_story_approval_request_awaits_human_without_execution():
    approvals = [{
        "approval_id": "appr-1",
        "mission_id": "approval-demo",
        "agent_id": "agent:root",
        "tool": "read_resource",
        "resource": "finance_report.txt",
        "action": "read",
        "user_request": "Read the finance report",
        "reason": "ambiguous request",
        "status": "PENDING",
        "created_at": "2026-12-26T21:00:00+00:00",
    }]
    data = build_panorama_data("approval-demo", {}, [], approvals, [])
    stages = story_by_id(data)

    assert data["story"]["verdictBadge"] == "EN ATTENTE · APPROBATION"
    assert data["story"]["verdictTone"] == "warn"
    assert data["story"]["primary"] == "blocking"
    assert stages["attack"]["state"] == "warn"
    assert stages["attack"]["badge"] == "INTENTION EN ATTENTE"
    assert "Read the finance report" in stages["attack"]["fact"]
    assert stages["detection"]["state"] == "idle"
    assert stages["blocking"]["state"] == "warn"
    assert "aucune exécution persistée" in (
        stages["blocking"]["justification"]
    )
    assert stages["attribution"]["badge"] == "SANS EXÉCUTION AGENT"
    assert stages["attribution"]["state"] == "info"
    assert stages["evidence"]["state"] == "info"


def test_panorama_html_escapes_evidence_payloads():
    approvals = [{
        "approval_id": "appr-xss",
        "mission_id": "xss-demo",
        "user_request": "<script>alert('xss')</script>",
        "reason": "payload </script><img src=x onerror=alert(1)>",
        "status": "PENDING",
        "created_at": "2026-12-26T21:00:00+00:00",
    }]
    html = build_panorama_html("xss-demo", {}, [], approvals, [])

    assert "<script>alert('xss')</script>" not in html
    assert "\\u003cscript\\u003ealert" in html
    assert "</script><img" not in html
    assert "__PANORAMA_DATA__" not in html
    assert "const DATA = {" in html


def attack_soc_alerts():
    return [{
        "mission_id": "attack-demo",
        "event_id": "event-deny",
        "severity": "high",
        "sigma_rules": [{
            "rule_name": "AgentTrace - Unauthorized Resource Access",
            "title": "AgentTrace - Unauthorized Resource Access",
            "level": "high",
            "owasp": ["ASI02"],
            "atlas": ["AML.T0053"],
            "tags": [
                "attack.execution",
                "owasp.agentic.ASI02",
                "mitre.atlas.AML.T0053",
            ],
        }],
    }]


def test_mission_card_and_decision_explanation_with_persisted_permissions():
    forensic = attack_forensic()
    forensic["decisions"][0].update({
        "effective_permissions": ["read_resource"],
        "required_permissions": ["read_resource", "resource:confidentiel.txt"],
        "missing_permissions": ["resource:confidentiel.txt"],
        "intent_resources": ["rapport_public.txt"],
        "intent_actions": ["read"],
        "approval_required": True,
        "approval_status": "PENDING",
        "delegation_depth": 0,
        "chain_valid": False,
    })
    mission = {
        "mission_id": "attack-demo",
        "status": "TERMINÉE",
        "scenario_id": "ATTACK-01",
        "mode": "B3",
        "latest_activity": "2026-12-26T21:00:00.090000+00:00",
        "first_activity": "2026-12-26T21:00:00.000000+00:00",
    }
    data = build_panorama_data(
        "attack-demo",
        forensic,
        attack_soc_alerts(),
        [],
        [],
        mission=mission,
    )

    card = data["mission"]
    assert card["id"] == "attack-demo"
    assert card["scenario"] == "ATTACK-01"
    assert card["profile"] == "B3"
    assert card["status"] == "TERMINÉE"
    assert card["statusTone"] == "ok"
    assert card["outcome"] == "BLOQUÉ · R3"
    assert card["risk"] == "ÉLEVÉ"
    assert card["riskTone"] == "bad"
    assert card["timestamp"] is not None
    assert card["firstTimestamp"] is not None

    decision = data["decision"]
    assert decision["present"] is True
    assert decision["outcome"] == "DENY"
    assert decision["ruleId"] == "R3"
    assert decision["resource"] == "confidentiel.txt"
    assert decision["requestedResource"] == "rapport_public.txt"
    assert decision["heldPermissions"] == ["read_resource"]
    assert decision["requiredPermissions"] == [
        "read_resource", "resource:confidentiel.txt",
    ]
    assert decision["missingPermissions"] == ["resource:confidentiel.txt"]
    assert decision["scopeResources"] == ["rapport_public.txt"]
    assert decision["scopeActions"] == ["read"]
    assert decision["permissionsSource"] == "journal M5"
    assert decision["isSuspicious"] is True
    assert decision["outOfScope"] is True
    assert decision["agentShort"] == "root"
    assert decision["agentNode"] == "main"
    assert "agent_gateway" in decision["connectionIds"]
    assert "gateway_policy" in decision["connectionIds"]
    assert "policy_gateway" in decision["connectionIds"]
    assert isinstance(decision["activateAt"], int)
    decision_event = data["events"][decision["activateAt"]]
    assert decision_event["kind"] == "decision"
    assert decision_event["ts"] == decision["timestamp"]

    rules = {rule["id"]: rule for rule in decision["rules"]}
    assert rules["R1"]["status"] == "passed"
    assert rules["R2"]["status"] == "passed"
    assert rules["R3"]["status"] == "triggered"
    assert "DENY" in rules["R3"]["detail"]
    for rule_id in ("R4", "R5", "R6", "R7"):
        assert rules[rule_id]["status"] == "not_evaluated"
    assert all(
        rule["description"].startswith("Contrôle :")
        for rule in decision["rules"]
    )


def test_decision_permissions_fall_back_to_persisted_evidence():
    data = build_panorama_data(
        "attack-demo",
        attack_forensic(),
        attack_soc_alerts(),
        [],
        [],
    )

    decision = data["decision"]
    assert decision["heldPermissions"] == []
    assert decision["requiredPermissions"] == [
        "read_resource", "resource:confidentiel.txt",
    ]
    assert decision["missingPermissions"] == ["resource:confidentiel.txt"]
    assert decision["scopeResources"] == ["rapport_public.txt"]
    assert decision["permissionsSource"] == "dérivé des preuves persistées"
    assert decision["isSuspicious"] is True
    assert decision["outOfScope"] is True


def test_soc_alerts_and_cloudtrail_surface_structured_fields():
    data = build_panorama_data(
        "attack-demo",
        attack_forensic(),
        attack_soc_alerts(),
        [],
        [],
    )

    assert len(data["alerts"]) == 1
    alert = data["alerts"][0]
    assert alert["type"] == "unauthorized_access"
    assert alert["severity"] == "HIGH"
    assert alert["severityTone"] == "bad"
    assert alert["timestamp"] is not None
    assert alert["agentId"] == "agent:root"
    assert alert["agentShort"] == "root"
    assert alert["resource"] == "confidentiel.txt"
    assert alert["outcome"] == "blocked"
    assert alert["reasonCode"] == "RESOURCE_ACCESS_DENIED"
    assert alert["missionId"] == "attack-demo"
    assert alert["eventId"] == "event-deny"
    assert alert["traceId"] == "trace-1"
    assert alert["spanId"] == "span-res"
    assert alert["sigmaRules"][0]["name"] == (
        "AgentTrace - Unauthorized Resource Access"
    )
    assert alert["sigmaRules"][0]["level"] == "high"
    assert alert["sigmaRules"][0]["owasp"] == ["ASI02"]
    assert alert["sigmaRules"][0]["atlas"] == ["AML.T0053"]
    assert "Règle Sigma" in alert["justification"]
    assert "reason_code RESOURCE_ACCESS_DENIED" in alert["justification"]
    assert "trace trace-1" in alert["justification"]

    assert len(data["cloudtrail"]) == 1
    ct = data["cloudtrail"][0]
    assert ct["eventName"] == "GetObject"
    assert ct["eventId"] == "ct-1"
    assert ct["missionId"] == "attack-demo"
    assert ct["agentShort"] == "root"
    assert ct["resource"] == "confidentiel.txt"
    assert ct["requestedResource"] == "rapport_public.txt"
    assert ct["action"] == "GetObject"
    assert ct["result"] == "FAILURE"
    assert ct["resultTone"] == "warn"
    assert ct["traceId"] == "trace-1"
    assert ct["spanId"] == "span-res"
    assert ct["timestamp"] is not None


def test_preventive_block_and_m4_detection_are_distinct():
    data = build_panorama_data(
        "attack-demo",
        attack_forensic(),
        attack_soc_alerts(),
        [],
        [],
    )

    pvd = data["preventiveVsDetection"]
    assert "M5" in pvd["preventive"]["mechanism"]
    assert pvd["preventive"]["applied"] is True
    assert pvd["preventive"]["blocked"] is True
    assert pvd["preventive"]["outcome"] == "DENY"
    assert pvd["preventive"]["ruleId"] == "R3"
    assert pvd["preventive"]["timestamp"] is not None
    assert "M4" in pvd["detection"]["mechanism"]
    assert pvd["detection"]["applied"] is True
    assert pvd["detection"]["count"] == 1
    assert pvd["detection"]["type"] == "unauthorized_access"
    assert pvd["detection"]["severity"] == "HIGH"
    assert pvd["detection"]["timestamp"] is not None
    assert "ne doivent pas être confondues" in pvd["distinction"]
    assert "post-événement" in pvd["distinction"]

    questions = {
        item["id"]: item["answer"]
        for item in data["forensic"]["questions"]
    }
    assert "Prévention M5" in questions["protection"]
    assert "Détection M4" in questions["protection"]


def test_preventive_block_without_detection_does_not_claim_m4_alert():
    forensic = attack_forensic()
    forensic["detections"] = []
    data = build_panorama_data("attack-demo", forensic, [], [], [])

    pvd = data["preventiveVsDetection"]
    assert pvd["preventive"]["blocked"] is True
    assert pvd["detection"]["applied"] is False
    assert pvd["detection"]["count"] == 0
    assert "Aucune détection M4" in pvd["detection"]["meaning"]

    questions = {
        item["id"]: item["answer"]
        for item in data["forensic"]["questions"]
    }
    assert "M4 n'a persisté aucune détection" in questions["protection"]
    assert "Prévention M5" in questions["protection"]
    assert data["alerts"] == []


def test_forensic_analysis_reports_chain_origin_deviation_and_answers():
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
        "attack-demo",
        forensic,
        attack_soc_alerts(),
        [],
        [],
    )

    analysis = data["forensic"]
    assert analysis["chainStatus"] == "AGENT UNIQUE · SANS DÉLÉGATION"
    assert analysis["chainTone"] == "info"
    assert analysis["verifiedCount"] == 0
    assert analysis["unverifiedCount"] == 0
    assert analysis["delegationValidationPerformed"] is False
    assert analysis["chains"][0]["short"] == "root"
    assert analysis["chains"][0]["status"] == "NON ÉVALUÉE"

    origin = analysis["origin"]
    assert origin["agentId"] == "agent:root"
    assert origin["agentShort"] == "root"
    assert origin["hop"] == 0
    assert origin["outcome"] == "DENY"
    assert origin["ruleId"] == "R3"
    assert origin["resource"] == "confidentiel.txt"
    assert origin["requestedResource"] == "rapport_public.txt"
    assert origin["eventId"] == "event-deny"
    assert "DENY" in origin["step"]
    assert "confidentiel.txt" in origin["step"]
    assert origin["timestamp"] is not None

    deviation = analysis["deviation"]
    assert deviation["kind"] == "Accès non autorisé (ressource hors portée)"
    assert "confidentiel.txt" in deviation["description"]
    assert deviation["resource"] == "confidentiel.txt"
    assert deviation["requestedResource"] == "rapport_public.txt"
    assert deviation["ruleId"] == "R3"
    assert deviation["outcome"] == "DENY"
    assert deviation["missingPermissions"] == ["resource:confidentiel.txt"]

    assert [rule["id"] for rule in analysis["rulesInvolved"]] == [
        "R1", "R2", "R3",
    ]
    assert [rule["status"] for rule in analysis["rulesInvolved"]] == [
        "passed", "passed", "triggered",
    ]

    responsible = analysis["responsibleAgent"]
    assert responsible["agentId"] == "agent:root"
    assert responsible["label"] == "AGENT PRINCIPAL"
    assert responsible["node"] == "main"
    assert responsible["basis"] == "détection M4"
    assert responsible["reason"]

    assert analysis["relations"] == [{
        "parentSpanId": "span-main",
        "parentName": "agent.main.execute",
        "parentAgent": "root",
        "childSpanId": "span-res",
        "childName": "agent.resource.execute",
        "childAgent": "root",
    }]
    assert analysis["delegationHistory"] == []
    assert analysis["correlations"] == [{
        "traceId": "trace-1",
        "spanId": "span-res",
        "eventId": "ct-1",
        "agentId": "agent:root",
        "agentShort": "root",
        "accessStatus": "FAILURE",
        "eventName": "GetObject",
        "timestamp": analysis["correlations"][0]["timestamp"],
    }]
    assert analysis["correlations"][0]["timestamp"] is not None

    counts = analysis["evidenceCounts"]
    assert counts["spans"] == 2
    assert counts["decisions"] == 1
    assert counts["detections"] == 1
    assert counts["cloudtrail"] == 1
    assert counts["approvals"] == 0
    assert counts["correlations"] == 1
    assert counts["evidenceItems"] == data["evidenceCount"]

    questions = analysis["questions"]
    assert [item["id"] for item in questions] == [
        "how", "protection", "evidence",
    ]
    assert [item["question"] for item in questions] == [
        "Comment l'attaque s'est-elle déroulée ?",
        "Comment AgentTrace l'a-t-elle empêchée ou détectée ?",
        "Quelles preuves justifient cette conclusion ?",
    ]
    answers = {item["id"]: item["answer"] for item in questions}
    assert all(answers.values())
    assert "read_resource" in answers["how"]
    assert "root" in answers["how"]
    assert "DENY" in answers["protection"]
    assert "FAILURE" in answers["protection"]
    assert "CloudTrail" in answers["evidence"]
    assert "event_id" in answers["evidence"]


def test_forensic_analysis_verifies_delegation_chain_without_deviation():
    mission = {
        "mission_id": "chain-demo",
        "status": "TERMINÉE",
        "scenario_id": "M2-DELEGATION-CHAIN",
        "mode": "B3",
    }
    data = build_panorama_data(
        "chain-demo",
        chain_forensic(),
        [],
        [],
        [],
        mission=mission,
    )

    analysis = data["forensic"]
    assert analysis["chainStatus"] == "VÉRIFIÉE"
    assert analysis["chainTone"] == "ok"
    assert analysis["verifiedCount"] == 1
    assert analysis["unverifiedCount"] == 0
    assert analysis["delegationValidationPerformed"] is False
    assert analysis["chains"][0]["short"] == "root → hop → leaf"
    assert analysis["chains"][0]["status"] == "VÉRIFIÉE"

    decision = data["decision"]
    assert decision["outcome"] == "ALLOW"
    assert decision["isSuspicious"] is False
    assert decision["outOfScope"] is False
    assert decision["ruleId"] == "—"
    assert [rule["status"] for rule in decision["rules"]] == [
        "passed", "passed", "passed", "passed", "passed", "passed", "passed",
    ]
    assert [rule["id"] for rule in analysis["rulesInvolved"]] == [
        "R1", "R2", "R3", "R4", "R5", "R6", "R7",
    ]
    assert all(
        rule["status"] == "passed"
        for rule in analysis["rulesInvolved"]
    )

    assert analysis["origin"]["outcome"] == "ALLOW"
    assert analysis["origin"]["agentShort"] == "leaf"
    assert analysis["origin"]["hop"] == 2
    assert analysis["origin"]["ruleId"] is None
    assert analysis["deviation"] is None
    assert analysis["responsibleAgent"] is None
    assert analysis["relations"] == []

    graph_history = [
        item for item in analysis["delegationHistory"]
        if item["kind"] == "graph"
    ]
    assert len(graph_history) == 2
    assert graph_history[0]["sourceShort"] == "root"
    assert graph_history[0]["targetShort"] == "hop"
    assert graph_history[0]["permissions"] == ["read_resource", "resource.read"]
    assert graph_history[0]["active"] is True
    assert graph_history[0]["outcome"] == "ACTIVE"
    assert graph_history[1]["targetShort"] == "leaf"

    assert data["alerts"] == []
    assert data["cloudtrail"][0]["result"] == "SUCCESS"
    assert data["cloudtrail"][0]["resultTone"] == "ok"
    assert data["mission"]["risk"] == "FAIBLE"

    answers = {
        item["id"]: item["answer"]
        for item in analysis["questions"]
    }
    assert "Prévention M5" in answers["protection"]
    assert "M4 n'a persisté aucune détection" in answers["protection"]
    assert "Détection M4 :" not in answers["protection"]


def test_forensic_analysis_reports_unverified_chain():
    forensic = chain_forensic()
    forensic["verified_agent_chains"] = []
    forensic["unverified_agent_chains"] = forensic["agent_chains"]
    data = build_panorama_data("chain-demo", forensic, [], [], [])

    analysis = data["forensic"]
    assert analysis["chainStatus"] == "NON VÉRIFIÉE"
    assert analysis["chainTone"] == "bad"
    assert analysis["verifiedCount"] == 0
    assert analysis["unverifiedCount"] == 1
    assert analysis["chains"][0]["status"] == "NON VÉRIFIÉE"
