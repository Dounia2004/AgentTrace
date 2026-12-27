"""NetworkX model and view helpers for the AgentTrace SOC dashboard.

Pure functions over the panoramic scene data built from persisted monitoring
evidence. Nothing here invents events: every node, edge, agent and verdict is
derived from the evidence dictionaries produced by ``dashboard.panorama``.
"""

from datetime import datetime, timezone

import networkx as nx


LAYERS = [
    {
        "id": "intent",
        "code": "01",
        "title": "INTENTION & IDENTITÉ",
        "subtitle": "User · M3 Intent Compiler · M1 Identity Registry · Mission Token",
        "nodes": ("user", "m3", "m1"),
    },
    {
        "id": "delegation",
        "code": "02",
        "title": "DÉLÉGATION",
        "subtitle": "Main Agent · Sub-agents · Resource Agent · M2 Delegation Registry",
        "nodes": ("main", "sub_a", "sub_b"),
    },
    {
        "id": "access",
        "code": "03",
        "title": "CONTRÔLE D'ACCÈS",
        "subtitle": "M5 MCP Gateway · Moteur de politiques R1–R7",
        "nodes": ("gateway", "policy"),
    },
    {
        "id": "execution",
        "code": "04",
        "title": "EXÉCUTION",
        "subtitle": "MCP Server · Outils MCP · Ressources simulées · CloudTrail",
        "nodes": ("mcp", "storage", "cloudtrail"),
    },
    {
        "id": "detection",
        "code": "05",
        "title": "DÉTECTION & INVESTIGATION",
        "subtitle": "M4 Detection Engine · OpenTelemetry · Decision Log / PostgreSQL · M6 Forensic Correlation",
        "nodes": ("otel", "decision_log", "m4", "m6"),
    },
]

LAYER_BY_ID = {layer["id"]: layer for layer in LAYERS}
LAYER_BY_NODE = {
    node_id: layer
    for layer in LAYERS
    for node_id in layer["nodes"]
}

NODE_HOP = {"main": 0, "sub_a": 1, "sub_b": 2}
HOP_NODE = {hop: node_id for node_id, hop in NODE_HOP.items()}

STATE_LABELS = {
    "idle": "INACTIF",
    "active": "EN COURS / EXÉCUTÉ",
    "info": "INFORMATION",
    "ok": "AUTORISÉ",
    "warn": "EN ATTENTE",
    "bad": "REFUSÉ / INCIDENT",
    "responsible": "RESPONSABLE",
}

STATE_TONES = {
    "idle": "idle",
    "active": "blue",
    "info": "blue",
    "ok": "green",
    "warn": "amber",
    "bad": "red",
    "responsible": "red",
}

CATEGORY_LABELS = {
    "approval": "APPROBATION M3",
    "registry": "IDENTITÉ M1",
    "span": "TRACE OTEL",
    "decision": "DÉCISION M5",
    "cloudtrail": "CLOUDTRAIL",
    "detection": "DÉTECTION M4",
    "incident": "INCIDENT M6",
    "correlation": "CORRÉLATION M6",
    "chain": "CHAÎNE M2",
    "evidence": "PREUVE",
}

M5_DECISION_OUTCOMES = ("ALLOW", "DENY", "REQUIRE_APPROVAL")


def _dict(value):
    return value if isinstance(value, dict) else {}


def _list(value, key):
    if not isinstance(value, dict):
        return []
    items = value.get(key)
    return items if isinstance(items, list) else []


def _to_ms(value):
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            if abs(value) >= 10**14:
                return int(value // 1_000_000)
            return int(value)
        except (OverflowError, ValueError):
            return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return _to_ms(int(text))
        except ValueError:
            pass
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return int(parsed.timestamp() * 1000)
    return None


def format_ms(value):
    ms = _to_ms(value)
    if ms is None:
        return "—"
    try:
        return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    except (OverflowError, OSError, ValueError):
        return str(value)


def _canon_agent(value):
    text = str(value or "").strip()
    if not text:
        return ""
    return text if text.startswith("agent:") else f"agent:{text}"


def _agent_short(value):
    return _canon_agent(value).removeprefix("agent:")[:8]


def _extend_unique(target, values):
    for value in values or []:
        text = str(value)
        if text and text not in target:
            target.append(text)


def state_label(state):
    return STATE_LABELS.get(str(state or "idle"), str(state or "idle").upper())


def state_tone(state):
    return STATE_TONES.get(str(state or "idle"), "idle")


# ============================================================
# ARCHITECTURE GRAPH (NetworkX)
# ============================================================

def build_architecture_graph(data):
    """Build the directed 5-layer architecture graph from panorama data."""
    data = _dict(data)
    graph = nx.DiGraph()
    graph.graph["mission_id"] = str(data.get("missionId") or "")
    graph.graph["layers"] = [layer["id"] for layer in LAYERS]

    for node in _list(data, "nodes"):
        if not isinstance(node, dict):
            continue
        node_id = str(node.get("id") or "")
        if not node_id:
            continue
        layer = LAYER_BY_NODE.get(node_id, {})
        evidence = [item for item in (node.get("evidence") or []) if isinstance(item, dict)]
        graph.add_node(
            node_id,
            id=node_id,
            label=str(node.get("title") or node_id),
            layer=layer.get("id", "detection"),
            layer_code=layer.get("code", "05"),
            layer_title=layer.get("title", "—"),
            state=str(node.get("state") or "idle"),
            badge=str(node.get("badge") or ""),
            detail=str(node.get("detail") or ""),
            evidence=evidence,
            evidence_count=len(evidence),
            responsible=bool(node.get("responsible")),
            responsible_badge=str(node.get("responsibleBadge") or ""),
            idle_detail=str(node.get("idleDetail") or ""),
        )

    for edge in _list(data, "edges"):
        if not isinstance(edge, dict):
            continue
        source = str(edge.get("from") or "")
        target = str(edge.get("to") or "")
        if source not in graph or target not in graph:
            continue
        evidence = [item for item in (edge.get("evidence") or []) if isinstance(item, dict)]
        graph.add_edge(
            source,
            target,
            id=str(edge.get("id") or f"{source}_{target}"),
            from_id=source,
            to_id=target,
            label=str(edge.get("label") or ""),
            state=str(edge.get("state") or "idle"),
            evidence=evidence,
            evidence_count=len(evidence),
        )
    return graph


def layer_nodes(graph, layer_id):
    return [
        node_id
        for node_id in graph.nodes
        if graph.nodes[node_id].get("layer") == layer_id
    ]


# ============================================================
# STATE AT A REPLAY INSTANT
# ============================================================

def _activations(data):
    events = [ev for ev in _list(data, "events") if isinstance(ev, dict)]
    activation = {}
    for index, event in enumerate(events):
        for target in event.get("targets") or []:
            if target not in activation:
                activation[target] = index
    items = []
    for key in ("nodes", "edges"):
        items.extend(item for item in _list(data, key) if isinstance(item, dict))
    for item in items:
        item_id = item.get("id")
        if item.get("evidence") and item_id not in activation and events:
            activation[item_id] = len(events) - 1
    return activation


def _state_updates(data, item_id, cursor):
    merged = {}
    events = [ev for ev in _list(data, "events") if isinstance(ev, dict)]
    for index in range(min(max(cursor, 0), len(events))):
        updates = _dict(events[index].get("updates")).get(item_id)
        if isinstance(updates, dict):
            merged.update(updates)
    return merged


def _node_display_state(node, cursor, update, activation):
    if not node.get("evidence"):
        return "idle"
    act = activation.get(node.get("id"))
    if act is None or cursor <= act:
        return "idle"
    if node.get("responsible"):
        at = node.get("responsibleAt")
        at = act if at is None else at
        if cursor > at:
            return "responsible"
    if update and update.get("state"):
        return str(update["state"])
    state = node.get("state")
    return str(state) if state and state != "idle" else "active"


def _edge_display_state(edge, cursor, update, activation):
    if not edge.get("evidence"):
        return "idle"
    act = activation.get(edge.get("id"))
    if act is None or cursor <= act:
        return "idle"
    if update and update.get("state"):
        return str(update["state"])
    state = edge.get("state")
    return str(state) if state and state != "idle" else "active"


def graph_state_at(data, cursor, graph=None):
    """Return node/edge states and a NetworkX snapshot at ``cursor``.

    ``cursor`` is the number of processed timeline events (0 = before the
    first event, N = all events). Future events are hidden: a node or edge is
    only active when its activation event is strictly before the cursor,
    mirroring the panoramic replay.
    """
    data = _dict(data)
    events = [ev for ev in _list(data, "events") if isinstance(ev, dict)]
    try:
        cursor = int(cursor or 0)
    except (TypeError, ValueError):
        cursor = 0
    cursor = max(0, min(cursor, len(events)))
    activation = _activations(data)
    if graph is None:
        graph = build_architecture_graph(data)
    snapshot = graph.copy()

    nodes = {}
    for node in _list(data, "nodes"):
        if not isinstance(node, dict):
            continue
        node_id = str(node.get("id") or "")
        if not node_id:
            continue
        update = _state_updates(data, node_id, cursor)
        state = _node_display_state(node, cursor, update, activation)
        act = activation.get(node_id)
        info = {
            "id": node_id,
            "label": str(node.get("title") or node_id),
            "layer": LAYER_BY_NODE.get(node_id, {}).get("id", "detection"),
            "state": state,
            "stateLabel": state_label(state),
            "tone": state_tone(state),
            "badge": str(
                update.get("badge")
                or (node.get("badge") if state != "idle" else "SANS PREUVE")
                or ""
            ),
            "detail": str(
                update.get("detail")
                or (node.get("detail") if state != "idle" else node.get("idleDetail"))
                or ""
            ),
            "activated": act is not None and cursor > act,
            "activatedAt": act,
            "evidenceCount": len(node.get("evidence") or []),
        }
        nodes[node_id] = info
        if node_id in snapshot:
            snapshot.nodes[node_id].update(info)

    edges = {}
    for edge in _list(data, "edges"):
        if not isinstance(edge, dict):
            continue
        edge_id = str(edge.get("id") or "")
        if not edge_id:
            continue
        update = _state_updates(data, edge_id, cursor)
        state = _edge_display_state(edge, cursor, update, activation)
        act = activation.get(edge_id)
        info = {
            "id": edge_id,
            "from": str(edge.get("from") or ""),
            "to": str(edge.get("to") or ""),
            "label": str(edge.get("label") or ""),
            "state": state,
            "stateLabel": state_label(state),
            "tone": state_tone(state),
            "activated": act is not None and cursor > act,
            "activatedAt": act,
            "evidenceCount": len(edge.get("evidence") or []),
        }
        edges[edge_id] = info
        source, target = info["from"], info["to"]
        if snapshot.has_edge(source, target):
            snapshot[source][target].update(info)

    decision = _dict(data.get("decision"))
    activate_at = decision.get("activateAt")
    decision_active = (
        bool(decision.get("isSuspicious"))
        and activate_at is not None
        and cursor > activate_at
    )
    suspect_agent = decision.get("agentNode") if decision_active else None
    decision_paths = (
        [path for path in (decision.get("connectionIds") or [])]
        if decision_active
        else []
    )
    latest_outcome = None
    for index in range(min(cursor, len(events))):
        event = events[index]
        if event.get("kind") != "decision":
            continue
        title = str(event.get("title") or "")
        for token in ("REQUIRE_APPROVAL", "DENY", "ALLOW"):
            if token in title:
                latest_outcome = token
                break
    if decision_active and decision.get("outcome"):
        latest_outcome = str(decision.get("outcome"))

    return {
        "cursor": cursor,
        "totalEvents": len(events),
        "nodes": nodes,
        "edges": edges,
        "executedNodes": [
            node_id for node_id, info in nodes.items() if info["state"] != "idle"
        ],
        "executedEdges": [
            edge_id for edge_id, info in edges.items() if info["state"] != "idle"
        ],
        "inactiveNodes": [
            node_id for node_id, info in nodes.items() if info["state"] == "idle"
        ],
        "inactiveEdges": [
            edge_id for edge_id, info in edges.items() if info["state"] == "idle"
        ],
        "suspectAgent": suspect_agent,
        "decisionPaths": decision_paths,
        "decisionOutcome": latest_outcome,
        "graph": snapshot,
    }


# ============================================================
# TIMELINE
# ============================================================

def _hop_agents(forensic):
    mapping = {}
    for decision in _list(forensic, "decisions"):
        if not isinstance(decision, dict):
            continue
        hop = decision.get("hop")
        aid = _canon_agent(decision.get("agent_id"))
        if aid and isinstance(hop, int) and hop >= 0:
            mapping.setdefault(hop, aid)
    return mapping


def _event_agent(event, hop_agents):
    for field in event.get("fields") or []:
        if not isinstance(field, (list, tuple)) or len(field) < 2:
            continue
        label = str(field[0] or "")
        if "agent" not in label.lower():
            continue
        value = str(field[1] or "").strip()
        if not value or value in ("—", "-"):
            continue
        head = value.split("·")[0].strip()
        if head and head not in ("—", "-"):
            return _canon_agent(head)
    for target in event.get("targets") or []:
        if target in NODE_HOP:
            aid = hop_agents.get(NODE_HOP[target])
            if aid:
                return aid
    return None


def normalize_timeline(data, forensic=None, mission_id=None):
    """Normalize panoramic events into a chronological, mission-scoped timeline."""
    data = _dict(data)
    forensic = _dict(forensic)
    mission_key = str(
        mission_id
        or data.get("missionId")
        or forensic.get("mission_id")
        or "—"
    )
    hop_agents = _hop_agents(forensic)
    timeline = []
    for order, event in enumerate(_list(data, "events")):
        if not isinstance(event, dict):
            continue
        ts = _to_ms(event.get("ts"))
        kind = str(event.get("kind") or "event")
        aid = _event_agent(event, hop_agents)
        timeline.append({
            "index": order + 1,
            "order": order,
            "ts": ts,
            "timestamp": format_ms(ts),
            "category": kind,
            "categoryLabel": CATEGORY_LABELS.get(kind, kind.upper()),
            "mission_id": mission_key,
            "agent": aid,
            "agentShort": _agent_short(aid) if aid else None,
            "title": str(event.get("title") or ""),
            "detail": str(event.get("detail") or ""),
            "tone": str(event.get("tone") or "info"),
            "targets": list(event.get("targets") or []),
            "fields": [
                [str(pair[0]), str(pair[1])]
                for pair in (event.get("fields") or [])
                if isinstance(pair, (list, tuple)) and len(pair) >= 2
            ],
        })
    return timeline


def event_at_cursor(timeline, cursor):
    total = len(timeline or [])
    if total == 0 or cursor <= 0:
        return None
    index = min(max(int(cursor), 1), total) - 1
    return timeline[index]


# ============================================================
# EVIDENCE VIEWS
# ============================================================

def _span_view(span):
    attrs = _dict(span.get("attributes"))
    aid = _canon_agent(
        span.get("agent_id") or attrs.get("agent.id") or attrs.get("agent_id")
    )
    start_ts = _to_ms(span.get("start_time"))
    end_ts = _to_ms(span.get("end_time"))
    duration = (
        max(0, end_ts - start_ts)
        if start_ts is not None and end_ts is not None else None
    )
    return {
        "name": str(span.get("name") or "span"),
        "span_id": str(span.get("span_id") or "—"),
        "parent_span_id": (
            str(span["parent_span_id"])
            if span.get("parent_span_id") else None
        ),
        "trace_id": str(
            span.get("trace_id")
            or attrs.get("trace.id")
            or attrs.get("trace_id")
            or "—"
        ),
        "agent": aid,
        "agentShort": _agent_short(aid) if aid else None,
        "timestamp": format_ms(start_ts),
        "endTimestamp": format_ms(end_ts),
        "ts": start_ts,
        "durationMs": duration,
        "status": str(span.get("status") or "—"),
        "attributes": attrs,
    }


def _decision_view(decision):
    aid = _canon_agent(decision.get("agent_id"))
    return {
        "event_id": str(decision.get("event_id") or "—"),
        "timestamp": format_ms(decision.get("timestamp")),
        "ts": _to_ms(decision.get("timestamp")),
        "agent": aid,
        "agentShort": _agent_short(aid) if aid else "—",
        "hop": decision.get("hop"),
        "mode": str(decision.get("mode") or "—"),
        "tool": str(decision.get("tool") or "—"),
        "action": str(decision.get("action") or "—"),
        "resource": str(decision.get("resource") or "—"),
        "outcome": str(decision.get("outcome") or "—"),
        "rule_id": decision.get("rule_id"),
        "reason": str(decision.get("reason") or "—"),
        "evaluated_rules": [str(r) for r in (decision.get("evaluated_rules") or [])],
        "held_permissions": [
            str(p) for p in (
                decision.get("effective_permissions")
                or decision.get("agent_permissions")
                or []
            )
        ],
        "delegated_permissions": [
            str(p) for p in (decision.get("delegated_permissions") or [])
        ],
        "required_permissions": [
            str(p) for p in (decision.get("required_permissions") or [])
        ],
        "missing_permissions": [
            str(p) for p in (decision.get("missing_permissions") or [])
        ],
        "intent_resources": [str(p) for p in (decision.get("intent_resources") or [])],
        "intent_actions": [str(p) for p in (decision.get("intent_actions") or [])],
        "is_delegated": bool(decision.get("is_delegated")),
        "delegation_depth": decision.get("delegation_depth"),
        "approval_required": bool(decision.get("approval_required")),
        "approval_status": decision.get("approval_status"),
    }


def _detection_view(detection):
    aid = _canon_agent(detection.get("agent_id"))
    return {
        "event_id": str(detection.get("event_id") or "—"),
        "timestamp": format_ms(detection.get("timestamp")),
        "ts": _to_ms(detection.get("timestamp")),
        "event_type": str(detection.get("event_type") or "détection"),
        "agent": aid,
        "agentShort": _agent_short(aid) if aid else "—",
        "resource": str(detection.get("resource") or "—"),
        "reason_code": str(detection.get("reason_code") or "—"),
        "event_outcome": str(detection.get("event_outcome") or "—"),
        "mission_id": str(detection.get("mission_id") or "—"),
        "trace_id": str(detection.get("trace_id") or "—"),
        "span_id": str(detection.get("span_id") or "—"),
        "source": str(detection.get("source") or "—"),
    }


def _normalize_cloudtrail(data, forensic):
    normalized = []
    for event in _list(data, "cloudtrail"):
        if not isinstance(event, dict):
            continue
        normalized.append({
            "eventName": str(event.get("eventName") or "Event"),
            "eventId": str(event.get("eventId") or "—"),
            "timestamp": format_ms(event.get("timestamp")),
            "ts": _to_ms(event.get("timestamp")),
            "missionId": str(event.get("missionId") or "—"),
            "agent": _canon_agent(event.get("agentId")),
            "agentShort": str(event.get("agentShort") or "—"),
            "resource": str(event.get("resource") or "—"),
            "requestedResource": str(event.get("requestedResource") or "—"),
            "action": str(event.get("action") or event.get("eventName") or "Event"),
            "result": str(event.get("result") or "—"),
            "resultTone": str(event.get("resultTone") or "info"),
            "error": event.get("error"),
            "traceId": str(event.get("traceId") or "—"),
            "spanId": str(event.get("spanId") or "—"),
        })
    if normalized:
        return normalized
    for event in _list(forensic, "cloudtrail_events"):
        if not isinstance(event, dict):
            continue
        extra = _dict(_dict(event.get("additionalEventData")).get("AgentTrace"))
        access = str(
            extra.get("accessStatus")
            or ("FAILURE" if event.get("errorCode") else "SUCCESS")
        )
        principal = _canon_agent(_dict(event.get("userIdentity")).get("principalId"))
        resources = _list(event, "resources")
        arn = _dict(resources[0]).get("ARN") if resources else None
        accessed = str(
            extra.get("accessedResource")
            or _dict(event.get("requestParameters")).get("key")
            or arn
            or "—"
        )
        normalized.append({
            "eventName": str(event.get("eventName") or "Event"),
            "eventId": str(event.get("eventID") or "—"),
            "timestamp": format_ms(event.get("eventTime")),
            "ts": _to_ms(event.get("eventTime")),
            "missionId": str(extra.get("missionId") or forensic.get("mission_id") or "—"),
            "agent": principal,
            "agentShort": _agent_short(principal) if principal else "—",
            "resource": accessed,
            "requestedResource": str(extra.get("requestedResource") or "—"),
            "action": str(event.get("eventName") or "Event"),
            "result": access,
            "resultTone": "warn" if access == "FAILURE" else "ok",
            "error": extra.get("errorMessage") or event.get("errorCode"),
            "traceId": str(extra.get("traceId") or "—"),
            "spanId": str(extra.get("spanId") or "—"),
        })
    return normalized


def _delegation_edges(forensic):
    graph = _dict(forensic.get("delegation_graph"))
    edges = []
    for edge in _list(graph, "edges"):
        if not isinstance(edge, dict):
            continue
        source = _canon_agent(edge.get("source"))
        target = _canon_agent(edge.get("target"))
        edges.append({
            "source": source,
            "target": target,
            "sourceShort": _agent_short(source),
            "targetShort": _agent_short(target),
            "delegationId": str(edge.get("delegation_id") or "—"),
            "missionId": str(edge.get("mission_id") or "—"),
            "permissions": [
                str(p) for p in (edge.get("delegated_permissions") or [])
            ],
            "active": bool(edge.get("is_active")),
        })
    return edges


def _correlation_view(correlation):
    event = _dict(correlation.get("event"))
    aid = _canon_agent(correlation.get("agent_id"))
    event_time = event.get("eventTime")
    ts = _to_ms(event_time)
    if ts is None and isinstance(event.get("timestamp"), (int, float)):
        ts = _to_ms(event.get("timestamp"))
    return {
        "traceId": str(correlation.get("trace_id") or "—"),
        "spanId": str(correlation.get("span_id") or "—"),
        "eventId": str(correlation.get("event_id") or "—"),
        "agent": aid,
        "agentShort": _agent_short(aid) if aid else "—",
        "accessStatus": str(correlation.get("access_status") or "—"),
        "eventName": str(event.get("eventName") or "—"),
        "timestamp": format_ms(ts),
        "ts": ts,
    }


def _relations_from_spans(spans):
    by_id = {
        str(span.get("span_id")): span
        for span in spans
        if isinstance(span, dict) and span.get("span_id")
    }
    relations = []
    for span in spans:
        if not isinstance(span, dict):
            continue
        parent_id = span.get("parent_span_id")
        if not parent_id:
            continue
        parent = by_id.get(str(parent_id), {})
        relations.append({
            "parentSpanId": str(parent_id),
            "parentName": str(parent.get("name") or "—"),
            "parentAgent": _agent_short(parent.get("agent_id")) or "—",
            "childSpanId": str(span.get("span_id") or "—"),
            "childName": str(span.get("name") or "—"),
            "childAgent": _agent_short(span.get("agent_id")) or "—",
        })
    return relations


# ============================================================
# AGENT INVENTORY
# ============================================================

def agents_inventory(data, forensic=None, mission_id=None):
    """Build the agent inventory for the selected mission from persisted evidence."""
    data = _dict(data)
    forensic = _dict(forensic)
    mission_key = str(
        mission_id
        or forensic.get("mission_id")
        or data.get("missionId")
        or "—"
    )
    agents = {}

    def ensure(raw_id):
        aid = _canon_agent(raw_id)
        if not aid:
            return None
        if aid not in agents:
            agents[aid] = {
                "id": aid,
                "short": _agent_short(aid),
                "name": aid.removeprefix("agent:"),
                "owner": "",
                "role": "Agent observé",
                "parent": None,
                "parentAgent": None,
                "children": [],
                "mission": mission_key,
                "depth": None,
                "node": None,
                "isRoot": False,
                "permissions": [],
                "heldPermissions": [],
                "delegatedPermissions": [],
                "requiredPermissions": [],
                "missingPermissions": [],
                "scopeResources": [],
                "scopeActions": [],
                "delegationGraphIncoming": [],
                "delegationGraphOutgoing": [],
                "delegationHistory": [],
                "spans": [],
                "decisions": [],
                "detections": [],
                "cloudtrail": [],
                "events": [],
            }
        return agents[aid]

    hop_agents = _hop_agents(forensic)

    graph = _dict(forensic.get("delegation_graph"))
    for node in _list(graph, "nodes"):
        if not isinstance(node, dict):
            continue
        rec = ensure(node.get("id"))
        if not rec:
            continue
        if node.get("name"):
            rec["name"] = str(node["name"])
        if node.get("owner"):
            rec["owner"] = str(node["owner"])
        if node.get("is_root"):
            rec["isRoot"] = True

    for edge in _delegation_edges(forensic):
        src = ensure(edge["source"])
        dst = ensure(edge["target"])
        if not src or not dst:
            continue
        if dst["id"] not in src["children"]:
            src["children"].append(dst["id"])
        if dst["parent"] is None:
            dst["parent"] = src["id"]
        record = {
            "source": src["id"],
            "target": dst["id"],
            "sourceShort": src["short"],
            "targetShort": dst["short"],
            "delegationId": edge["delegationId"],
            "permissions": list(edge["permissions"]),
            "active": edge["active"],
            "origin": "M2 graph",
        }
        src["delegationGraphOutgoing"].append(record)
        dst["delegationGraphIncoming"].append(record)
        _extend_unique(dst["delegatedPermissions"], edge["permissions"])

    decisions_sorted = sorted(
        (d for d in _list(forensic, "decisions") if isinstance(d, dict)),
        key=lambda d: _to_ms(d.get("timestamp")) or 0,
    )
    for decision in decisions_sorted:
        aid = _canon_agent(decision.get("agent_id"))
        rec = ensure(aid)
        if not rec:
            continue
        rec["decisions"].append(_decision_view(decision))
        tool = str(decision.get("tool") or "")
        effective = (
            decision.get("effective_permissions")
            or decision.get("agent_permissions")
            or []
        )
        required = [str(p) for p in (decision.get("required_permissions") or [])]
        missing = [str(p) for p in (decision.get("missing_permissions") or [])]
        if effective:
            rec["heldPermissions"] = [str(p) for p in effective]
        _extend_unique(rec["scopeResources"], decision.get("intent_resources") or [])
        _extend_unique(rec["scopeActions"], decision.get("intent_actions") or [])
        if tool == "delegation.create":
            child_id = ""
            permissions = []
            for req in required:
                parts = req.split(":")
                if len(parts) >= 3 and parts[0] == "delegate":
                    child_id = child_id or parts[1]
                    permissions.append(":".join(parts[2:]))
            if not permissions:
                permissions = [
                    str(p) for p in (decision.get("delegated_permissions") or [])
                ]
            if child_id and str(decision.get("outcome")) == "ALLOW":
                child = ensure(child_id)
                if child:
                    _extend_unique(child["delegatedPermissions"], permissions)
                    if child["parent"] is None:
                        child["parent"] = rec["id"]
                    if child["id"] not in rec["children"]:
                        rec["children"].append(child["id"])
            continue
        if required:
            rec["requiredPermissions"] = required
            if not effective:
                rec["heldPermissions"] = [p for p in required if p not in missing]
        if missing or required:
            rec["missingPermissions"] = missing

    for span in _list(forensic, "spans"):
        if not isinstance(span, dict):
            continue
        attrs = _dict(span.get("attributes"))
        rec = ensure(
            span.get("agent_id") or attrs.get("agent.id") or attrs.get("agent_id")
        )
        if rec:
            rec["spans"].append(_span_view(span))

    for detection in _list(forensic, "detections"):
        if not isinstance(detection, dict):
            continue
        rec = ensure(detection.get("agent_id"))
        if rec:
            rec["detections"].append(_detection_view(detection))

    for event in _normalize_cloudtrail(data, forensic):
        rec = ensure(event.get("agent")) if event.get("agent") else None
        if rec:
            rec["cloudtrail"].append(event)

    timeline = normalize_timeline(data, forensic=forensic, mission_id=mission_key)
    for item in timeline:
        rec = ensure(item.get("agent")) if item.get("agent") else None
        if rec:
            rec["events"].append({
                "index": item["index"],
                "timestamp": item["timestamp"],
                "ts": item["ts"],
                "categoryLabel": item["categoryLabel"],
                "title": item["title"],
                "detail": item["detail"],
                "tone": item["tone"],
            })

    for entry in _list(_dict(data.get("forensic")), "delegationHistory"):
        if not isinstance(entry, dict):
            continue
        source_id = _canon_agent(entry.get("source"))
        target_id = _canon_agent(entry.get("target"))
        normalized = {
            "kind": str(entry.get("kind") or "delegation"),
            "source": source_id,
            "target": target_id,
            "sourceShort": str(entry.get("sourceShort") or _agent_short(source_id)),
            "targetShort": (
                str(entry.get("targetShort") or (_agent_short(target_id) if target_id else "—"))
            ),
            "permissions": [str(p) for p in (entry.get("permissions") or [])],
            "active": bool(entry.get("active")),
            "delegationId": str(entry.get("delegationId") or "—"),
            "timestamp": format_ms(entry.get("timestamp")),
            "outcome": str(entry.get("outcome") or "—"),
        }
        for aid in (source_id, target_id):
            if aid in agents:
                agents[aid]["delegationHistory"].append(normalized)

    def depth_of(aid, seen=None):
        rec = agents.get(aid)
        if not rec:
            return None
        if rec.get("parent") not in agents:
            return 0
        seen = set() if seen is None else set(seen)
        if aid in seen:
            return 0
        seen.add(aid)
        parent_depth = depth_of(rec["parent"], seen)
        return 0 if parent_depth is None else parent_depth + 1

    for aid, rec in agents.items():
        rec["depth"] = depth_of(aid)
        rec["node"] = HOP_NODE.get(rec["depth"])
        has_children = bool(rec.get("children"))
        executes = bool(rec.get("cloudtrail")) or any(
            str(d.get("tool") or "") != "delegation.create"
            for d in rec["decisions"]
        )
        if rec.get("parent") is None and hop_agents.get(0) == aid:
            rec["isRoot"] = True
        if rec.get("isRoot") or (rec.get("parent") is None and has_children):
            rec["role"] = "Agent principal (racine)"
        elif rec.get("parent") and has_children:
            rec["role"] = "Sous-agent délégué (relais)"
        elif rec.get("parent") and executes:
            rec["role"] = "Agent de ressources (exécutant)"
        elif rec.get("parent"):
            rec["role"] = "Sous-agent délégué"
        elif executes or rec.get("spans"):
            rec["role"] = "Agent observé"
        rec["parentAgent"] = rec.get("parent")
        rec["children"] = sorted(rec["children"])
        rec["permissions"] = list(rec["heldPermissions"])

    return sorted(
        agents.values(),
        key=lambda rec: (
            rec["depth"] if rec["depth"] is not None else 99,
            rec["short"],
            rec["id"],
        ),
    )


def agent_node_map(forensic):
    """Map architecture agent nodes (main/sub_a/sub_b) to observed agents."""
    hop_agents = _hop_agents(forensic)
    return {
        HOP_NODE[hop]: aid
        for hop, aid in hop_agents.items()
        if hop in HOP_NODE
    }


# ============================================================
# COMPONENT / CONNECTION INSPECTION
# ============================================================

def inspect_node(data, node_id, forensic=None, agents=None):
    """Return everything the backend recorded for one architecture node."""
    data = _dict(data)
    forensic = _dict(forensic)
    node = next(
        (
            item for item in _list(data, "nodes")
            if isinstance(item, dict) and item.get("id") == node_id
        ),
        None,
    )
    if node is None:
        return None
    layer = LAYER_BY_NODE.get(node_id, {})
    evidence = [
        item for item in (node.get("evidence") or [])
        if isinstance(item, dict)
    ]
    if agents is None:
        agents = agents_inventory(data, forensic)
    agents_by_id = {agent["id"]: agent for agent in agents or []}
    related_ids = []
    if node_id in NODE_HOP:
        hop = NODE_HOP[node_id]
        aid = _hop_agents(forensic).get(hop)
        if aid:
            related_ids.append(aid)
    for agent in agents or []:
        if agent.get("node") == node_id and agent["id"] not in related_ids:
            related_ids.append(agent["id"])
    related_agents = [
        {
            "id": aid,
            "short": _agent_short(aid),
            "role": agents_by_id.get(aid, {}).get("role", "Agent observé"),
        }
        for aid in related_ids
    ]

    payload = {
        "kind": "node",
        "id": node_id,
        "label": str(node.get("title") or node_id),
        "layer": layer.get("id"),
        "layerCode": layer.get("code"),
        "layerTitle": layer.get("title"),
        "state": str(node.get("state") or "idle"),
        "stateLabel": state_label(node.get("state")),
        "tone": state_tone(node.get("state")),
        "badge": str(node.get("badge") or ""),
        "detail": str(node.get("detail") or ""),
        "idleDetail": str(node.get("idleDetail") or ""),
        "responsible": bool(node.get("responsible")),
        "responsibleBadge": str(node.get("responsibleBadge") or ""),
        "evidence": evidence,
        "evidenceCount": len(evidence),
        "missionId": str(
            data.get("missionId")
            or forensic.get("mission_id")
            or "—"
        ),
        "relatedAgents": related_agents,
        "decision": None,
        "rules": [],
        "decisionParameters": {},
        "cloudtrail": [],
        "attempts": [],
    }

    decision = _dict(data.get("decision"))
    if decision.get("present"):
        decision_block = {
            "outcome": str(decision.get("outcome") or "—"),
            "ruleId": str(decision.get("ruleId") or "—"),
            "reason": decision.get("reason"),
            "meaning": str(decision.get("meaning") or ""),
            "tool": str(decision.get("tool") or "—"),
            "action": str(decision.get("action") or "—"),
            "resource": str(decision.get("resource") or "—"),
            "requestedResource": str(decision.get("requestedResource") or "—"),
            "agentId": str(decision.get("agentId") or "—"),
            "agentShort": str(decision.get("agentShort") or "—"),
            "hop": decision.get("hop"),
            "evaluatedRules": [
                str(rule) for rule in (decision.get("evaluatedRules") or [])
            ],
            "heldPermissions": [
                str(p) for p in (decision.get("heldPermissions") or [])
            ],
            "requiredPermissions": [
                str(p) for p in (decision.get("requiredPermissions") or [])
            ],
            "missingPermissions": [
                str(p) for p in (decision.get("missingPermissions") or [])
            ],
            "permissionsSource": str(decision.get("permissionsSource") or "—"),
        }
        if node_id in ("gateway", "policy"):
            payload["decision"] = decision_block
        if node_id in ("policy", "decision_log"):
            payload["rules"] = [
                {
                    "id": str(rule.get("id") or ""),
                    "title": str(rule.get("title") or ""),
                    "description": str(rule.get("description") or ""),
                    "status": str(rule.get("status") or "not_evaluated"),
                    "detail": str(rule.get("detail") or ""),
                }
                for rule in (decision.get("rules") or [])
                if isinstance(rule, dict)
            ]
            payload["decisionParameters"] = {
                "resource": decision_block["resource"],
                "requestedResource": decision_block["requestedResource"],
                "tool": decision_block["tool"],
                "action": decision_block["action"],
                "agentId": decision_block["agentId"],
                "heldPermissions": decision_block["heldPermissions"],
                "requiredPermissions": decision_block["requiredPermissions"],
                "missingPermissions": decision_block["missingPermissions"],
            }
        elif node_id == "gateway":
            payload["decisionParameters"] = {
                "resource": decision_block["resource"],
                "tool": decision_block["tool"],
                "action": decision_block["action"],
                "agentId": decision_block["agentId"],
            }

    if node_id in ("storage", "cloudtrail", "mcp"):
        payload["cloudtrail"] = [
            item for item in _list(data, "cloudtrail") if isinstance(item, dict)
        ]
        payload["attempts"] = [
            _decision_view(decision_item)
            for decision_item in _list(forensic, "decisions")
            if isinstance(decision_item, dict)
        ]
    return payload


def inspect_edge(data, edge_id, forensic=None):
    """Return everything recorded for one directed architecture connection."""
    data = _dict(data)
    forensic = _dict(forensic)
    edge = next(
        (
            item for item in _list(data, "edges")
            if isinstance(item, dict) and item.get("id") == edge_id
        ),
        None,
    )
    if edge is None:
        return None
    titles = {
        node.get("id"): str(node.get("title") or node.get("id"))
        for node in _list(data, "nodes")
        if isinstance(node, dict)
    }
    evidence = [
        item for item in (edge.get("evidence") or [])
        if isinstance(item, dict)
    ]
    permissions = []
    delegations = []
    trace_ids = []
    event_ids = []
    for item in evidence:
        for field in item.get("fields") or []:
            if not isinstance(field, (list, tuple)) or len(field) < 2:
                continue
            label = str(field[0] or "")
            if "permission" in label.lower():
                for part in str(field[1] or "").split(","):
                    perm = part.strip()
                    if perm and perm not in permissions:
                        permissions.append(perm)
        raw = _dict(item.get("raw"))
        if "delegated_permissions" in raw or "delegation_id" in raw:
            delegation = {
                "source": _canon_agent(raw.get("source")),
                "target": _canon_agent(raw.get("target")),
                "permissions": [
                    str(p) for p in (raw.get("delegated_permissions") or [])
                ],
                "delegationId": str(raw.get("delegation_id") or "—"),
                "active": bool(raw.get("is_active")),
            }
            if delegation not in delegations:
                delegations.append(delegation)
        for key in ("trace_id", "traceId"):
            value = raw.get(key)
            if value and str(value) not in trace_ids:
                trace_ids.append(str(value))
        extra = _dict(raw.get("additionalEventData"))
        agenttrace = _dict(extra.get("AgentTrace"))
        if agenttrace.get("traceId") and str(agenttrace["traceId"]) not in trace_ids:
            trace_ids.append(str(agenttrace["traceId"]))
        for key in ("event_id", "eventID"):
            value = raw.get(key)
            if value and str(value) not in event_ids:
                event_ids.append(str(value))
        if raw.get("eventID") and str(raw["eventID"]) not in event_ids:
            event_ids.append(str(raw["eventID"]))

    source = str(edge.get("from") or "")
    target = str(edge.get("to") or "")
    decision_block = None
    decision = _dict(data.get("decision"))
    if decision.get("present"):
        decision_block = {
            "outcome": str(decision.get("outcome") or "—"),
            "ruleId": str(decision.get("ruleId") or "—"),
            "reason": decision.get("reason"),
            "agentId": str(decision.get("agentId") or "—"),
            "agentShort": str(decision.get("agentShort") or "—"),
            "resource": str(decision.get("resource") or "—"),
            "requestedResource": str(decision.get("requestedResource") or "—"),
            "heldPermissions": [
                str(p) for p in (decision.get("heldPermissions") or [])
            ],
            "requiredPermissions": [
                str(p) for p in (decision.get("requiredPermissions") or [])
            ],
            "missingPermissions": [
                str(p) for p in (decision.get("missingPermissions") or [])
            ],
        }
        if edge_id in (
            "agent_gateway", "gateway_mcp", "gateway_policy", "policy_gateway",
        ):
            for perm in (
                decision_block["missingPermissions"]
                + decision_block["requiredPermissions"]
            ):
                if perm and perm not in permissions:
                    permissions.append(perm)
    return {
        "kind": "edge",
        "id": edge_id,
        "from": source,
        "to": target,
        "fromLabel": titles.get(source, source),
        "toLabel": titles.get(target, target),
        "label": str(edge.get("label") or ""),
        "state": str(edge.get("state") or "idle"),
        "stateLabel": state_label(edge.get("state")),
        "tone": state_tone(edge.get("state")),
        "evidence": evidence,
        "evidenceCount": len(evidence),
        "permissions": permissions,
        "delegations": delegations,
        "traceIds": trace_ids,
        "eventIds": event_ids,
        "decision": decision_block,
        "missionId": str(
            data.get("missionId")
            or forensic.get("mission_id")
            or "—"
        ),
    }


# ============================================================
# FORENSIC SECTIONS
# ============================================================

def forensic_sections(forensic=None, data=None, mission_id=None):
    """Normalize the forensic report and state explicit evidence gaps."""
    forensic = _dict(forensic)
    data = _dict(data)
    mission_key = str(
        mission_id
        or forensic.get("mission_id")
        or data.get("missionId")
        or "—"
    )
    analysis = _dict(data.get("forensic"))

    spans = [
        _span_view(span)
        for span in _list(forensic, "spans")
        if isinstance(span, dict)
    ]
    spans.sort(key=lambda item: item.get("ts") if item.get("ts") is not None else 1 << 62)

    decisions = [
        _decision_view(decision)
        for decision in _list(forensic, "decisions")
        if isinstance(decision, dict)
    ]
    decisions.sort(key=lambda item: item.get("ts") or 0)

    detections = [
        _detection_view(detection)
        for detection in _list(forensic, "detections")
        if isinstance(detection, dict)
    ]
    detections.sort(key=lambda item: item.get("ts") or 0)

    cloudtrail = _normalize_cloudtrail(data, forensic)

    delegation_edges = _delegation_edges(forensic)
    delegation_graph = _dict(forensic.get("delegation_graph"))
    delegation_nodes = [
        {
            "id": _canon_agent(node.get("id")),
            "name": str(node.get("name") or node.get("id") or "—"),
            "owner": str(node.get("owner") or "—"),
            "isRoot": bool(node.get("is_root")),
        }
        for node in _list(delegation_graph, "nodes")
        if isinstance(node, dict)
    ]

    correlations = [
        _correlation_view(correlation)
        for correlation in _list(forensic, "correlations")
        if isinstance(correlation, dict)
    ]
    if not correlations:
        correlations = [
            {
                "traceId": str(item.get("traceId") or "—"),
                "spanId": str(item.get("spanId") or "—"),
                "eventId": str(item.get("eventId") or "—"),
                "agent": _canon_agent(item.get("agentId")),
                "agentShort": str(item.get("agentShort") or "—"),
                "accessStatus": str(item.get("accessStatus") or "—"),
                "eventName": str(item.get("eventName") or "—"),
                "timestamp": format_ms(item.get("timestamp")),
                "ts": _to_ms(item.get("timestamp")),
            }
            for item in (analysis.get("correlations") or [])
            if isinstance(item, dict)
        ]

    verified_chains = [
        [_canon_agent(agent) for agent in chain]
        for chain in _list(forensic, "verified_agent_chains")
        if isinstance(chain, list)
    ]
    unverified_chains = [
        [_canon_agent(agent) for agent in chain]
        for chain in _list(forensic, "unverified_agent_chains")
        if isinstance(chain, list)
    ]
    agent_chains = [
        [_canon_agent(agent) for agent in chain]
        for chain in _list(forensic, "agent_chains")
        if isinstance(chain, list)
    ]
    chains = [
        {
            "agents": list(chain.get("agents") or []),
            "short": str(chain.get("short") or " → ".join(
                _agent_short(agent) for agent in (chain.get("agents") or [])
            )),
            "status": str(chain.get("status") or "NON ÉVALUÉE"),
            "tone": (
                "green" if chain.get("status") == "VÉRIFIÉE"
                else "red" if chain.get("status") == "NON VÉRIFIÉE"
                else "amber" if chain.get("status") == "NON ÉVALUÉE"
                else "blue"
            ),
        }
        for chain in (analysis.get("chains") or [])
        if isinstance(chain, dict)
    ]
    if not chains:
        for chain in verified_chains:
            chains.append({
                "agents": chain,
                "short": " → ".join(_agent_short(agent) for agent in chain),
                "status": "VÉRIFIÉE",
                "tone": "green",
            })
        for chain in unverified_chains:
            chains.append({
                "agents": chain,
                "short": " → ".join(_agent_short(agent) for agent in chain),
                "status": "NON VÉRIFIÉE",
                "tone": "red",
            })
        for chain in agent_chains:
            if chain not in verified_chains and chain not in unverified_chains:
                chains.append({
                    "agents": chain,
                    "short": " → ".join(_agent_short(agent) for agent in chain),
                    "status": "NON ÉVALUÉE",
                    "tone": "amber",
                })

    incidents = [
        incident for incident in _list(forensic, "incidents")
        if isinstance(incident, dict)
    ]
    relations = [
        relation for relation in (analysis.get("relations") or [])
        if isinstance(relation, dict)
    ]
    if not relations:
        relations = _relations_from_spans(_list(forensic, "spans"))

    chain_status = str(analysis.get("chainStatus") or "")
    verified_count = len(verified_chains)
    unverified_count = len(unverified_chains)
    validation_performed = bool(
        forensic.get("delegation_validation_performed")
        if "delegation_validation_performed" in forensic
        else analysis.get("delegationValidationPerformed")
    )

    absence = {
        "spans": (
            None if spans
            else "Aucune trace OpenTelemetry persistée pour cette mission."
        ),
        "decisions": (
            None if decisions
            else "Aucune décision de sécurité enregistrée pour cette mission."
        ),
        "detections": (
            None if detections
            else "Aucune détection M4 persistée pour cette mission."
        ),
        "cloudtrail": (
            None if cloudtrail
            else "Aucun événement CloudTrail associé à cette mission."
        ),
        "delegation": (
            None if delegation_edges or delegation_nodes
            else "Aucune relation de délégation M2 persistée pour cette mission."
        ),
        "correlations": (
            None if correlations
            else (
                "Corrélation non établie : aucun événement CloudTrail corrélable "
                "avec une trace OpenTelemetry n'est disponible."
                if not spans or not cloudtrail
                else "Corrélation non établie : aucun identifiant trace/span "
                "commun entre les traces OpenTelemetry et les événements CloudTrail."
            )
        ),
        "incidents": (
            None if incidents
            else "Aucun incident M6 identifié pour cette mission."
        ),
    }

    if unverified_count:
        absence["chains"] = (
            "Chaîne d'agents NON VÉRIFIÉE : la chaîne observée ne correspond pas "
            "au graphe de délégation M2."
        )
    elif verified_count:
        absence["chains"] = None
    elif chain_status == "AGENT UNIQUE · SANS DÉLÉGATION":
        absence["chains"] = (
            "Aucune chaîne déléguée à vérifier : un seul agent est observé, "
            "sans délégation M2."
        )
    elif chain_status == "AUCUNE CHAÎNE OBSERVÉE":
        absence["chains"] = (
            "Aucune chaîne d'agents vérifiée : aucune chaîne observée dans les "
            "traces OpenTelemetry."
        )
    elif validation_performed:
        absence["chains"] = (
            "Aucune chaîne d'agents vérifiée : la validation M2 n'a confirmé "
            "aucune chaîne observée."
        )
    else:
        absence["chains"] = (
            "Chaîne d'agents non vérifiée : validation M2 non effectuée "
            "(graphe de délégation indisponible)."
        )

    responsible = analysis.get("responsibleAgent")
    if responsible and isinstance(responsible, dict):
        basis = str(responsible.get("basis") or "attribution persistée")
        attribution = {
            "status": "ÉTAYÉE",
            "certainty": f"ÉTAYÉE PAR {basis.upper()}",
            "tone": "amber" if unverified_count else "green",
            "responsible": responsible,
            "message": (
                f"Agent responsable identifié : {responsible.get('label') or '—'} "
                f"({responsible.get('agentId') or '—'}) — base : {basis}. "
                f"Motif : {responsible.get('reason') or '—'}."
            ),
            "caveat": (
                "Chaîne d'agents non vérifiée : cette attribution reste à confirmer."
                if unverified_count else None
            ),
        }
    else:
        attribution = {
            "status": "NON ÉTABLIE",
            "certainty": "NON ÉTABLIE",
            "tone": "idle",
            "responsible": None,
            "message": (
                "Attribution non établie : les données disponibles ne permettent "
                "pas d'identifier un agent responsable avec certitude."
            ),
            "caveat": (
                absence["chains"]
                if unverified_count or not verification_ok(chain_status, verified_count)
                else None
            ),
        }

    return {
        "mission_id": mission_key,
        "spans": spans,
        "decisions": decisions,
        "detections": detections,
        "cloudtrail": cloudtrail,
        "delegationEdges": delegation_edges,
        "delegationNodes": delegation_nodes,
        "correlations": correlations,
        "relations": relations,
        "chains": chains,
        "verifiedChains": verified_chains,
        "unverifiedChains": unverified_chains,
        "agentChains": agent_chains,
        "verifiedCount": verified_count,
        "unverifiedCount": unverified_count,
        "delegationValidationPerformed": validation_performed,
        "incidents": incidents,
        "chainStatus": chain_status or "—",
        "chainTone": str(analysis.get("chainTone") or "idle"),
        "origin": analysis.get("origin"),
        "deviation": analysis.get("deviation"),
        "rulesInvolved": [
            rule for rule in (analysis.get("rulesInvolved") or [])
            if isinstance(rule, dict)
        ],
        "responsibleAgent": responsible if isinstance(responsible, dict) else None,
        "attribution": attribution,
        "questions": [
            question for question in (analysis.get("questions") or [])
            if isinstance(question, dict)
        ],
        "evidenceCounts": _dict(analysis.get("evidenceCounts")),
        "delegationHistory": [
            entry for entry in (analysis.get("delegationHistory") or [])
            if isinstance(entry, dict)
        ],
        "absence": absence,
        "hasEvidence": any((
            spans, decisions, detections, cloudtrail, delegation_edges,
            correlations, incidents,
        )),
    }


def verification_ok(chain_status, verified_count):
    return bool(verified_count) or chain_status == "AGENT UNIQUE · SANS DÉLÉGATION"
