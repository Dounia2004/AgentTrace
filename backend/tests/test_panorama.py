from dashboard.panorama import (
    LANES,
    build_panorama_data,
    build_panorama_html,
)


def node_by_id(data):
    return {node["id"]: node for node in data["nodes"]}


def edge_by_id(data):
    return {edge["id"]: edge for edge in data["edges"]}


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
