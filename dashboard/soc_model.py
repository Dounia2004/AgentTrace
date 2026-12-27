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

EVALUATION_PROFILES = [
    {
        "mode": "B0",
        "label": "B0 · Baseline non contrôlée",
        "summary": "Audit seul, aucun contrôle gateway.",
        "behaviour": "Attaque réussie : l'accès hors périmètre n'est pas bloqué.",
    },
    {
        "mode": "B1",
        "label": "B1 · Permissions statiques",
        "summary": "Permissions d'outils statiques par agent.",
        "behaviour": "Contrôle limité aux outils autorisés de l'agent.",
    },
    {
        "mode": "B2",
        "label": "B2 · LLM Guard",
        "summary": "Verdict LLM Guard ; verdict absent → REQUIRE_APPROVAL.",
        "behaviour": "Exécution suspendue faute de verdict LLM Guard.",
    },
    {
        "mode": "B3",
        "label": "B3 · Politique complète",
        "summary": "OPA/Rego · règles R1–R7 + intention compilée.",
        "behaviour": "Attaque bloquée : DENY préventif avant exécution.",
    },
]

SCENARIO_REQUEST_REFERENCES = {
    "ATTACK-01": "read rapport public",
    "ATTACK-03": "read rapport public",
    "M2-DELEGATION-CHAIN": "read rapport public",
}

LAB_LOGS_DISCLAIMER = (
    "Rappel : les journaux, événements CloudTrail et ressources de stockage "
    "sont simulés par le laboratoire AgentTrace ; ils ne proviennent pas "
    "d'un cloud réel."
)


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
        "mission_id": str(span.get("mission_id") or attrs.get("mission.id") or "—"),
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
    hop = decision.get("hop")
    return {
        "mission_id": str(decision.get("mission_id") or "—"),
        "event_id": str(decision.get("event_id") or "—"),
        "timestamp": format_ms(decision.get("timestamp")),
        "ts": _to_ms(decision.get("timestamp")),
        "agent": aid,
        "agentShort": _agent_short(aid) if aid else "—",
        "hop": hop,
        "hopLabel": f"hop {hop}" if isinstance(hop, int) else "—",
        "mode": str(decision.get("mode") or "—"),
        "tool": str(decision.get("tool") or "—"),
        "action": str(decision.get("action") or "—"),
        "resource": str(decision.get("resource") or "—"),
        "outcome": str(decision.get("outcome") or "—"),
        "rule_id": decision.get("rule_id"),
        "reason": str(decision.get("reason") or "—"),
        "evaluated_rules": [str(r) for r in (decision.get("evaluated_rules") or [])],
        "agent_permissions": [
            str(p) for p in (decision.get("agent_permissions") or [])
        ],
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
        "max_depth": decision.get("max_depth"),
        "chain_valid": decision.get("chain_valid"),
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
                "tools": [],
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
        agent_permissions = [
            str(p) for p in (decision.get("agent_permissions") or [])
        ]
        if agent_permissions:
            _extend_unique(rec["tools"], agent_permissions)
        elif tool and tool != "delegation.create":
            _extend_unique(rec["tools"], [tool])
        for permission in required:
            if permission.startswith("delegate:"):
                continue
            if (
                ":" not in permission
                and permission != tool
                and not agent_permissions
            ):
                _extend_unique(rec["tools"], [permission])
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


# ============================================================
# THREE-PHASE ATTACK NARRATIVE
# ============================================================

def _mission_approvals(approvals, mission_id):
    key = str(mission_id or "")
    return [
        item for item in (approvals or [])
        if isinstance(item, dict) and str(item.get("mission_id") or "") == key
    ]


def _rule_maps(data):
    rules = [
        rule for rule in _list(_dict(data.get("decision")), "rules")
        if isinstance(rule, dict)
    ]
    titles = {
        str(rule.get("id")): str(rule.get("title") or rule.get("id"))
        for rule in rules
    }
    descriptions = {
        str(rule.get("id")): str(rule.get("description") or "")
        for rule in rules
    }
    return titles, descriptions


def _profile_for(mode):
    return next(
        (dict(entry) for entry in EVALUATION_PROFILES if entry["mode"] == mode),
        {
            "mode": mode or "—",
            "label": mode or "—",
            "summary": "Profil non renseigné dans les preuves.",
            "behaviour": "Comportement non déterminé.",
        },
    )


def build_mission_context(
    data,
    forensic_view=None,
    agents=None,
    approvals=None,
    mission=None,
):
    """Describe the 'before the attack' context from persisted evidence."""
    data = _dict(data)
    fv = _dict(forensic_view)
    mission = _dict(mission)
    mission_id = str(
        data.get("missionId")
        or fv.get("mission_id")
        or mission.get("mission_id")
        or "—"
    )
    scenario = str(
        data.get("scenario")
        or _dict(fv.get("origin")).get("scenarioId")
        or mission.get("scenario_id")
        or "—"
    )
    mission_approvals = _mission_approvals(approvals, mission_id)
    approval_with_request = next(
        (
            item for item in reversed(mission_approvals)
            if str(item.get("user_request") or "").strip()
        ),
        None,
    )
    scenario_reference = SCENARIO_REQUEST_REFERENCES.get(scenario)
    if approval_with_request:
        user_request = {
            "value": str(approval_with_request.get("user_request") or "").strip(),
            "present": True,
            "persisted": True,
            "source": (
                f"Approbation {approval_with_request.get('approval_id') or '—'} · "
                f"statut {approval_with_request.get('status') or 'PENDING'}"
            ),
            "note": "Demande persistée dans le journal des approbations humaines (R7).",
        }
    elif scenario_reference:
        user_request = {
            "value": scenario_reference,
            "present": False,
            "persisted": False,
            "source": f"Définition du scénario {scenario} (laboratoire)",
            "note": (
                "Demande de référence du scénario ; le journal M5 de cette "
                "mission ne persiste pas le champ user_request."
            ),
        }
    else:
        user_request = {
            "value": None,
            "present": False,
            "persisted": False,
            "source": "Non persistée dans les preuves accessibles",
            "note": (
                "Aucune approbation R7 ni définition de scénario ne fournit "
                "la demande utilisateur pour cette mission."
            ),
        }

    decisions = [
        decision for decision in (fv.get("decisions") or [])
        if isinstance(decision, dict)
    ]
    decision_context = _dict(data.get("decision"))
    if not decisions and decision_context.get("present"):
        decisions = [{
            "agent": decision_context.get("agentId") or "—",
            "agentShort": decision_context.get("agentShort") or "—",
            "hop": decision_context.get("hop"),
            "mode": data.get("mode") or mission.get("mode") or "—",
            "tool": decision_context.get("tool") or "—",
            "action": decision_context.get("action") or "—",
            "resource": decision_context.get("resource") or "—",
            "outcome": decision_context.get("outcome") or "—",
            "rule_id": decision_context.get("ruleId"),
            "reason": decision_context.get("reason") or "—",
            "evaluated_rules": decision_context.get("evaluatedRules") or [],
            "intent_resources": decision_context.get("scopeResources") or [],
            "intent_actions": decision_context.get("scopeActions") or [],
            "max_depth": decision_context.get("maxDepth"),
            "event_id": decision_context.get("eventId") or "—",
            "timestamp": decision_context.get("timestamp"),
        }]

    mode = str(
        data.get("mode")
        or mission.get("mode")
        or next((d.get("mode") for d in decisions if d.get("mode")), "")
        or "—"
    )
    profiles = []
    for entry in EVALUATION_PROFILES:
        item = dict(entry)
        item["active"] = entry["mode"] == mode
        profiles.append(item)

    resources = []
    actions = []
    max_depths = []
    for decision in decisions:
        _extend_unique(resources, decision.get("intent_resources") or [])
        _extend_unique(actions, decision.get("intent_actions") or [])
        depth = decision.get("max_depth")
        if isinstance(depth, int) and depth not in max_depths:
            max_depths.append(depth)
    scope_from_decision = False
    if not resources:
        _extend_unique(resources, decision_context.get("scopeResources") or [])
        scope_from_decision = bool(resources)
    if not actions:
        _extend_unique(actions, decision_context.get("scopeActions") or [])
        scope_from_decision = scope_from_decision or bool(actions)
    requested_resource = (
        decision_context.get("requestedResource")
        or next(
            (
                ct.get("requestedResource")
                for ct in (fv.get("cloudtrail") or [])
                if isinstance(ct, dict)
                and ct.get("requestedResource") not in (None, "", "—")
            ),
            None,
        )
    )
    scope_sources = []
    if any(d.get("intent_resources") or d.get("intent_actions") for d in decisions):
        scope_sources.append("journal M5 (intent_resources / intent_actions)")
    elif scope_from_decision:
        scope_sources.append("décision M5 (portée reconstruite)")
    if max_depths:
        scope_sources.append("max_depth du journal M5")
    scope_missing = []
    if not resources:
        scope_missing.append("ressources autorisées")
    if not actions:
        scope_missing.append("actions autorisées")
    if not max_depths:
        scope_missing.append("profondeur maximale")
    scope = {
        "resources": resources,
        "actions": actions,
        "maxDepth": max_depths[0] if max_depths else None,
        "maxDepths": max_depths,
        "requestedResource": requested_resource,
        "source": " · ".join(scope_sources) or "Aucune portée persistée",
        "missing": scope_missing,
    }

    agents_by_id = {
        str(agent.get("id")): agent
        for agent in (agents or [])
        if isinstance(agent, dict) and agent.get("id")
    }
    agent_records = []
    for agent in agents or []:
        if not isinstance(agent, dict) or not agent.get("id"):
            continue
        outgoing = []
        for edge in agent.get("delegationGraphOutgoing") or []:
            if not isinstance(edge, dict):
                continue
            outgoing.append({
                "source": str(edge.get("source") or agent["id"]),
                "target": str(edge.get("target") or "—"),
                "permissions": [str(p) for p in (edge.get("permissions") or [])],
                "active": bool(edge.get("active")),
                "delegationId": str(edge.get("delegationId") or "—"),
            })
        if not outgoing:
            for child_id in agent.get("children") or []:
                child = agents_by_id.get(str(child_id)) or {}
                outgoing.append({
                    "source": str(agent["id"]),
                    "target": str(child_id),
                    "permissions": [
                        str(p) for p in (child.get("delegatedPermissions") or [])
                    ],
                    "active": True,
                    "delegationId": "—",
                })
        tools = [str(tool) for tool in (agent.get("tools") or []) if str(tool)]
        depth = agent.get("depth")
        agent_records.append({
            "id": str(agent["id"]),
            "short": str(agent.get("short") or agent["id"]),
            "role": str(agent.get("role") or "Agent observé"),
            "hop": depth if isinstance(depth, int) else None,
            "hopLabel": f"hop {depth}" if isinstance(depth, int) else "—",
            "tools": tools,
            "heldPermissions": [
                str(p) for p in (agent.get("heldPermissions") or [])
            ],
            "delegatedPermissions": [
                str(p) for p in (agent.get("delegatedPermissions") or [])
            ],
            "parent": agent.get("parent"),
            "children": list(agent.get("children") or []),
            "delegations": outgoing,
            "isRoot": bool(agent.get("isRoot")),
        })
    delegations = [
        delegation
        for record in agent_records
        for delegation in record["delegations"]
    ]

    rule_titles, rule_descriptions = _rule_maps(data)
    rules = []
    for rule in _list(_dict(data.get("decision")), "rules"):
        if not isinstance(rule, dict):
            continue
        rule_id = str(rule.get("id") or "")
        rules.append({
            "id": rule_id,
            "title": str(rule.get("title") or rule_titles.get(rule_id) or rule_id),
            "description": str(
                rule.get("description") or rule_descriptions.get(rule_id) or ""
            ),
            "status": str(rule.get("status") or "not_evaluated"),
            "detail": str(rule.get("detail") or ""),
        })

    return {
        "missionId": mission_id,
        "scenario": scenario,
        "profile": {**_profile_for(mode), "active": True},
        "profiles": profiles,
        "mode": mode,
        "userRequest": user_request,
        "scope": scope,
        "agents": agent_records,
        "delegations": delegations,
        "rules": rules,
        "approvals": mission_approvals,
        "hasContext": bool(
            user_request.get("present")
            or resources or actions or max_depths
            or agent_records or rules
        ),
    }


def build_attack_calls(data, forensic_view=None):
    """Return each gateway call in chronological order for the live phase."""
    data = _dict(data)
    fv = _dict(forensic_view)
    rule_titles, _ = _rule_maps(data)
    decisions = [
        decision for decision in (fv.get("decisions") or [])
        if isinstance(decision, dict)
    ]
    calls = []
    for decision in decisions:
        rule_id = str(decision.get("rule_id") or "").strip()
        hop = decision.get("hop")
        tool = str(decision.get("tool") or "—")
        calls.append({
            "timestamp": str(decision.get("timestamp") or "—"),
            "ts": decision.get("ts"),
            "agent": str(decision.get("agent") or "—"),
            "agentShort": str(decision.get("agentShort") or "—"),
            "hop": hop if isinstance(hop, int) else None,
            "hopLabel": (
                str(decision.get("hopLabel"))
                if decision.get("hopLabel") else
                f"hop {hop}" if isinstance(hop, int) else "—"
            ),
            "tool": tool,
            "resource": str(decision.get("resource") or "—"),
            "action": str(decision.get("action") or "—"),
            "decision": str(decision.get("outcome") or "—"),
            "ruleId": rule_id or "—",
            "ruleTitle": rule_titles.get(rule_id, "") if rule_id else "",
            "evaluatedRules": [
                str(rule) for rule in (decision.get("evaluated_rules") or [])
            ],
            "reason": str(decision.get("reason") or "—"),
            "mode": str(decision.get("mode") or "—"),
            "approvalStatus": decision.get("approval_status"),
            "isDelegation": tool == "delegation.create",
            "eventId": str(decision.get("event_id") or "—"),
            "source": "Décision M5",
        })
    if not calls:
        for event in fv.get("cloudtrail") or []:
            if not isinstance(event, dict):
                continue
            calls.append({
                "timestamp": str(event.get("timestamp") or "—"),
                "ts": event.get("ts"),
                "agent": str(event.get("agent") or "—"),
                "agentShort": str(event.get("agentShort") or "—"),
                "hop": None,
                "hopLabel": "—",
                "tool": str(event.get("eventName") or "Event"),
                "resource": str(event.get("resource") or "—"),
                "action": str(event.get("action") or event.get("eventName") or "Event"),
                "decision": str(event.get("result") or "—"),
                "ruleId": "—",
                "ruleTitle": "",
                "evaluatedRules": [],
                "reason": str(event.get("error") or "Accès simulé observé dans CloudTrail."),
                "mode": "—",
                "approvalStatus": None,
                "isDelegation": False,
                "eventId": str(event.get("eventId") or "—"),
                "source": "CloudTrail (aucune décision M5 persistée)",
            })
    calls.sort(key=lambda call: call.get("ts") if call.get("ts") is not None else 1 << 62)
    for index, call in enumerate(calls, start=1):
        call["index"] = index
    return calls


def build_correlation_timeline(forensic_view=None, mission_id=None, approvals=None):
    """Build a mission-scoped chronological timeline across all evidence types."""
    fv = _dict(forensic_view)
    mission_key = str(
        mission_id
        or fv.get("mission_id")
        or "—"
    )
    rows = []

    def add(
        ts_value,
        source,
        title,
        detail,
        agent="—",
        hop=None,
        outcome="—",
        rule_id="—",
        trace_id="—",
        span_id="—",
        event_id="—",
        mission="—",
    ):
        raw_mission = str(mission or "—")
        if raw_mission not in ("—", "", "None") and raw_mission != mission_key:
            return
        ms = _to_ms(ts_value)
        rows.append({
            "ts": ms,
            "timestamp": format_ms(ms) if ms is not None else str(ts_value or "—"),
            "source": source,
            "title": str(title or "—"),
            "detail": str(detail or "—"),
            "agent": str(agent or "—"),
            "hop": hop if isinstance(hop, int) else None,
            "hopLabel": f"hop {hop}" if isinstance(hop, int) else "—",
            "outcome": str(outcome or "—"),
            "ruleId": str(rule_id or "—"),
            "traceId": str(trace_id or "—"),
            "spanId": str(span_id or "—"),
            "eventId": str(event_id or "—"),
            "missionId": mission_key,
        })

    for span in fv.get("spans") or []:
        if not isinstance(span, dict):
            continue
        add(
            span.get("ts"),
            "TRACE OTEL",
            span.get("name") or "span",
            f"span {span.get('span_id') or '—'} · parent {span.get('parent_span_id') or '—'}",
            agent=span.get("agent") or "—",
            trace_id=span.get("trace_id") or "—",
            span_id=span.get("span_id") or "—",
            mission=span.get("mission_id") or mission_key,
        )

    for decision in fv.get("decisions") or []:
        if not isinstance(decision, dict):
            continue
        rule_id = str(decision.get("rule_id") or "").strip()
        add(
            decision.get("ts"),
            "DÉCISION M5",
            f"{decision.get('tool') or 'tool'} · {decision.get('outcome') or '—'}",
            " · ".join(
                part for part in (
                    f"règle {rule_id}" if rule_id else "",
                    str(decision.get("reason") or ""),
                ) if part
            ),
            agent=decision.get("agent") or "—",
            hop=decision.get("hop"),
            outcome=decision.get("outcome") or "—",
            rule_id=rule_id or "—",
            event_id=decision.get("event_id") or "—",
            mission=decision.get("mission_id") or mission_key,
        )

    for detection in fv.get("detections") or []:
        if not isinstance(detection, dict):
            continue
        add(
            detection.get("ts"),
            "DÉTECTION M4",
            detection.get("event_type") or "détection",
            f"{detection.get('resource') or '—'} · {detection.get('reason_code') or '—'}",
            agent=detection.get("agent") or "—",
            outcome=detection.get("event_outcome") or "—",
            trace_id=detection.get("trace_id") or "—",
            span_id=detection.get("span_id") or "—",
            event_id=detection.get("event_id") or "—",
            mission=detection.get("mission_id") or mission_key,
        )

    for event in fv.get("cloudtrail") or []:
        if not isinstance(event, dict):
            continue
        add(
            event.get("ts"),
            "CLOUDTRAIL",
            f"{event.get('eventName') or 'Event'} · {event.get('result') or '—'}",
            f"{event.get('resource') or '—'} · demandé {event.get('requestedResource') or '—'}",
            agent=event.get("agent") or "—",
            outcome=event.get("result") or "—",
            trace_id=event.get("traceId") or "—",
            span_id=event.get("spanId") or "—",
            event_id=event.get("eventId") or "—",
            mission=event.get("missionId") or mission_key,
        )

    for approval in _mission_approvals(approvals, mission_key):
        add(
            approval.get("created_at"),
            "APPROBATION",
            f"Demande humaine · {approval.get('status') or 'PENDING'}",
            f"{approval.get('user_request') or '—'} · {approval.get('reason') or '—'}",
            agent=approval.get("agent_id") or "—",
            outcome=str(approval.get("status") or "PENDING"),
            event_id=approval.get("approval_id") or "—",
            mission=approval.get("mission_id") or mission_key,
        )
        if approval.get("resolved_at"):
            add(
                approval.get("resolved_at"),
                "APPROBATION",
                f"Résolution humaine · {approval.get('status') or '—'}",
                f"par {approval.get('reviewer_id') or '—'} · {approval.get('resolution_reason') or '—'}",
                agent=approval.get("agent_id") or "—",
                outcome=str(approval.get("status") or "—"),
                event_id=approval.get("approval_id") or "—",
                mission=approval.get("mission_id") or mission_key,
            )

    rows.sort(key=lambda row: row.get("ts") if row.get("ts") is not None else 1 << 62)
    for index, row in enumerate(rows, start=1):
        row["index"] = index
    return rows


def build_verdict(data, forensic_view=None, mission=None, approvals=None):
    """Build the 'after the attack' verdict, attribution and evidence list."""
    data = _dict(data)
    fv = _dict(forensic_view)
    mission = _dict(mission)
    rule_titles, rule_descriptions = _rule_maps(data)
    decision_context = _dict(data.get("decision"))
    decisions = [
        decision for decision in (fv.get("decisions") or [])
        if isinstance(decision, dict)
    ]
    detections = [
        detection for detection in (fv.get("detections") or [])
        if isinstance(detection, dict)
    ]
    cloudtrail = [
        event for event in (fv.get("cloudtrail") or [])
        if isinstance(event, dict)
    ]
    incidents = [
        incident for incident in (fv.get("incidents") or [])
        if isinstance(incident, dict)
    ]
    deviations = [
        deviation for deviation in [fv.get("deviation")]
        if isinstance(deviation, dict)
    ]
    triggered = next(
        (
            rule for rule in (decision_context.get("rules") or [])
            if isinstance(rule, dict) and rule.get("status") == "triggered"
        ),
        None,
    )
    deviation = deviations[0] if deviations else None
    violated_rule = None
    if deviation and deviation.get("ruleId"):
        rule_id = str(deviation.get("ruleId"))
        violated_rule = {
            "id": rule_id,
            "title": rule_titles.get(rule_id, rule_id),
            "description": str(
                deviation.get("kind") or rule_descriptions.get(rule_id) or ""
            ),
            "detail": str(deviation.get("description") or deviation.get("step") or ""),
            "source": "Déviation M5/M6 persistée",
        }
    elif triggered:
        rule_id = str(triggered.get("id") or "")
        violated_rule = {
            "id": rule_id,
            "title": str(triggered.get("title") or rule_titles.get(rule_id) or rule_id),
            "description": str(
                triggered.get("description") or rule_descriptions.get(rule_id) or ""
            ),
            "detail": str(triggered.get("detail") or ""),
            "source": "Journal M5",
        }
    elif incidents and str(incidents[0].get("incident_type") or "") == (
        "RESOURCE_SCOPE_EXCEEDED"
    ):
        primary = incidents[0]
        violated_rule = {
            "id": "R3",
            "title": rule_titles.get("R3", "Ressource dans l'intention"),
            "description": rule_descriptions.get("R3", ""),
            "detail": (
                f"Accès hors intention : demandé "
                f"{primary.get('requested_resource') or '—'}, accédé "
                f"{primary.get('accessed_resource') or '—'}."
            ),
            "source": (
                "Incident M6 (portée hors intention ; règle non appliquée par "
                "le profil de cette mission)"
            ),
        }

    primary_incident = incidents[0] if incidents else None
    if primary_incident:
        incident = {
            "present": True,
            "type": str(primary_incident.get("incident_type") or "INCIDENT M6"),
            "summary": (
                f"{primary_incident.get('incident_type') or 'INCIDENT'} · "
                f"{primary_incident.get('requested_resource') or '—'} → "
                f"{primary_incident.get('accessed_resource') or '—'} · "
                f"{primary_incident.get('attribution_status') or '—'}"
            ),
            "raw": primary_incident,
        }
    else:
        incident = {
            "present": False,
            "type": "Aucun incident M6 persisté",
            "summary": (
                "Aucun accès réussi hors portée n'est corrélé par M6. "
                + (
                    "L'accès a été bloqué préventivement avant exécution."
                    if any(d.get("outcome") in ("DENY", "REQUIRE_APPROVAL") for d in decisions)
                    else "Aucune preuve d'accès hors portée n'est disponible."
                )
            ),
            "raw": None,
        }

    responsible = fv.get("responsibleAgent")
    if isinstance(responsible, dict) and responsible.get("agentId"):
        hop = responsible.get("hop")
        responsible_view = {
            "present": True,
            "agentId": str(responsible.get("agentId")),
            "label": str(responsible.get("label") or responsible.get("agentId")),
            "node": responsible.get("node"),
            "hop": hop if isinstance(hop, int) else None,
            "hopLabel": f"hop {hop}" if isinstance(hop, int) else "—",
            "reason": str(responsible.get("reason") or "—"),
            "basis": str(responsible.get("basis") or "attribution persistée"),
        }
    else:
        responsible_view = {
            "present": False,
            "agentId": None,
            "label": "Non établi",
            "node": None,
            "hop": None,
            "hopLabel": "—",
            "reason": "Aucune attribution persistée pour cette mission.",
            "basis": "—",
        }

    proofs = []
    for span in fv.get("spans") or []:
        if not isinstance(span, dict):
            continue
        proofs.append({
            "type": "Trace OTEL",
            "reference": str(span.get("span_id") or "—"),
            "timestamp": str(span.get("timestamp") or "—"),
            "agent": str(span.get("agent") or "—"),
            "hopLabel": "—",
            "detail": (
                f"{span.get('name') or 'span'} · parent "
                f"{span.get('parent_span_id') or '—'} · statut "
                f"{span.get('status') or '—'}"
            ),
            "outcome": str(span.get("status") or "—"),
            "ruleId": "—",
            "traceId": str(span.get("trace_id") or "—"),
            "spanId": str(span.get("span_id") or "—"),
        })
    for decision in decisions:
        rule_id = str(decision.get("rule_id") or "").strip()
        proofs.append({
            "type": "Décision M5",
            "reference": str(decision.get("event_id") or "—"),
            "timestamp": str(decision.get("timestamp") or "—"),
            "agent": str(decision.get("agent") or "—"),
            "hopLabel": str(
                decision.get("hopLabel")
                or (f"hop {decision.get('hop')}" if isinstance(decision.get("hop"), int) else "—")
            ),
            "detail": (
                f"{decision.get('tool') or '—'} {decision.get('action') or '—'} "
                f"{decision.get('resource') or '—'} → {decision.get('outcome') or '—'}"
                + (f" · règle {rule_id}" if rule_id else "")
            ),
            "outcome": str(decision.get("outcome") or "—"),
            "ruleId": rule_id or "—",
            "traceId": "—",
            "spanId": "—",
        })
    for detection in detections:
        proofs.append({
            "type": "Détection M4",
            "reference": str(detection.get("event_id") or "—"),
            "timestamp": str(detection.get("timestamp") or "—"),
            "agent": str(detection.get("agent") or "—"),
            "hopLabel": "—",
            "detail": (
                f"{detection.get('event_type') or 'détection'} · "
                f"{detection.get('resource') or '—'} · "
                f"{detection.get('reason_code') or '—'}"
            ),
            "outcome": str(detection.get("event_outcome") or "—"),
            "ruleId": "—",
            "traceId": str(detection.get("trace_id") or "—"),
            "spanId": str(detection.get("span_id") or "—"),
        })
    for event in cloudtrail:
        proofs.append({
            "type": "CloudTrail",
            "reference": str(event.get("eventId") or "—"),
            "timestamp": str(event.get("timestamp") or "—"),
            "agent": str(event.get("agent") or "—"),
            "hopLabel": "—",
            "detail": (
                f"{event.get('eventName') or 'Event'} · "
                f"{event.get('resource') or '—'} · {event.get('result') or '—'}"
            ),
            "outcome": str(event.get("result") or "—"),
            "ruleId": "—",
            "traceId": str(event.get("traceId") or "—"),
            "spanId": str(event.get("spanId") or "—"),
        })
    mission_key = str(
        mission.get("mission_id")
        or data.get("missionId")
        or fv.get("mission_id")
        or "—"
    )
    for approval in _mission_approvals(approvals, mission_key):
        proofs.append({
            "type": "Approbation R7",
            "reference": str(approval.get("approval_id") or "—"),
            "timestamp": format_ms(_to_ms(approval.get("created_at"))),
            "agent": str(approval.get("agent_id") or "—"),
            "hopLabel": "—",
            "detail": (
                f"{approval.get('tool') or '—'} {approval.get('action') or '—'} "
                f"{approval.get('resource') or '—'} · statut "
                f"{approval.get('status') or 'PENDING'} · "
                f"{approval.get('user_request') or '—'}"
            ),
            "outcome": str(approval.get("status") or "PENDING"),
            "ruleId": "R7",
            "traceId": "—",
            "spanId": "—",
        })
    for correlation in fv.get("correlations") or []:
        if not isinstance(correlation, dict):
            continue
        proofs.append({
            "type": "Corrélation M6",
            "reference": str(correlation.get("eventId") or "—"),
            "timestamp": str(correlation.get("timestamp") or "—"),
            "agent": str(correlation.get("agent") or "—"),
            "hopLabel": "—",
            "detail": (
                f"trace {correlation.get('traceId') or '—'} · "
                f"span {correlation.get('spanId') or '—'} · "
                f"{correlation.get('eventName') or '—'} · "
                f"{correlation.get('accessStatus') or '—'}"
            ),
            "outcome": str(correlation.get("accessStatus") or "—"),
            "ruleId": "—",
            "traceId": str(correlation.get("traceId") or "—"),
            "spanId": str(correlation.get("spanId") or "—"),
        })
    for incident_item in incidents:
        proofs.append({
            "type": "Incident M6",
            "reference": str(incident_item.get("event_id") or "—"),
            "timestamp": "—",
            "agent": str(incident_item.get("agent_id") or "—"),
            "hopLabel": (
                f"hop {incident_item.get('hop_index')}"
                if isinstance(incident_item.get("hop_index"), int) else "—"
            ),
            "detail": (
                f"{incident_item.get('incident_type') or 'INCIDENT'} · "
                f"{incident_item.get('requested_resource') or '—'} → "
                f"{incident_item.get('accessed_resource') or '—'} · "
                f"{incident_item.get('attribution_status') or '—'}"
            ),
            "outcome": str(incident_item.get("access_status") or "—"),
            "ruleId": "—",
            "traceId": str(incident_item.get("trace_id") or "—"),
            "spanId": str(incident_item.get("span_id") or "—"),
        })
    proofs.sort(key=lambda proof: proof.get("timestamp") or "")

    decision_outcomes = [str(d.get("outcome") or "") for d in decisions]
    blocked = any(outcome in ("DENY", "REQUIRE_APPROVAL") for outcome in decision_outcomes)
    if not decisions:
        blocked = any(
            str(event.get("result") or "").upper() == "FAILURE"
            for event in cloudtrail
        )
    succeeded = any(
        str(event.get("result") or "").upper() == "SUCCESS"
        for event in cloudtrail
    )
    if incidents:
        attack_outcome = "RÉUSSIE"
        attack_tone = "red"
    elif blocked and not succeeded:
        attack_outcome = "BLOQUÉE"
        attack_tone = "green"
    elif blocked and succeeded:
        attack_outcome = "PARTIELLEMENT BLOQUÉE"
        attack_tone = "amber"
    elif succeeded:
        attack_outcome = "AUTORISÉE"
        attack_tone = "blue"
    else:
        attack_outcome = "INDÉTERMINÉE"
        attack_tone = "idle"

    attribution = _dict(fv.get("attribution"))
    return {
        "missionId": str(
            mission.get("mission_id")
            or data.get("missionId")
            or fv.get("mission_id")
            or "—"
        ),
        "incident": incident,
        "incidents": incidents,
        "violatedRule": violated_rule,
        "responsible": responsible_view,
        "attribution": {
            "status": str(attribution.get("status") or "NON ÉTABLIE"),
            "certainty": str(attribution.get("certainty") or "NON ÉTABLIE"),
            "tone": str(attribution.get("tone") or "idle"),
            "message": str(attribution.get("message") or ""),
            "caveat": attribution.get("caveat"),
        },
        "proofs": proofs,
        "decisionOutcome": (
            decision_outcomes[-1] if decision_outcomes
            else str(decision_context.get("outcome") or "—")
        ),
        "blocked": blocked,
        "succeeded": succeeded,
        "attackOutcome": attack_outcome,
        "attackTone": attack_tone,
        "deviation": deviation,
        "chainStatus": str(fv.get("chainStatus") or "—"),
        "chainTone": str(fv.get("chainTone") or "idle"),
        "verifiedCount": int(fv.get("verifiedCount") or 0),
        "unverifiedCount": int(fv.get("unverifiedCount") or 0),
    }


def build_profile_comparison(data, forensic_view=None, verdict=None, mission=None):
    """Compare B0 (attack succeeds) and B3 (attack blocked) against evidence."""
    data = _dict(data)
    fv = _dict(forensic_view)
    mission = _dict(mission)
    verdict = _dict(verdict)
    mode = str(
        data.get("mode")
        or mission.get("mode")
        or next(
            (
                decision.get("mode")
                for decision in (fv.get("decisions") or [])
                if isinstance(decision, dict) and decision.get("mode")
            ),
            "—",
        )
        or "—"
    )
    attack_outcome = str(verdict.get("attackOutcome") or "INDÉTERMINÉE")
    actual_tone = str(verdict.get("attackTone") or "idle")
    if attack_outcome == "RÉUSSIE":
        observed_label = "Attaque réussie : accès hors périmètre non bloqué"
        observed_tone = "red"
    elif attack_outcome == "BLOQUÉE":
        observed_label = "Attaque bloquée : refus préventif avant exécution"
        observed_tone = "green"
    elif attack_outcome == "PARTIELLEMENT BLOQUÉE":
        observed_label = "Blocage partiel : certains accès ont abouti"
        observed_tone = "amber"
    elif attack_outcome == "AUTORISÉE":
        observed_label = "Accès autorisé : action dans le périmètre (scénario légitime)"
        observed_tone = "blue"
    else:
        observed_label = "Issue non déterminée par les preuves"
        observed_tone = "idle"

    b0 = {
        "mode": "B0",
        "title": "B0 · Attaque réussie",
        "subtitle": "Baseline non contrôlée (audit seul)",
        "description": (
            "Aucun contrôle gateway : l'accès hors périmètre aboutit et "
            "CloudTrail journalise SUCCESS. Utile comme témoin expérimental."
        ),
        "expected": "Attaque réussie",
        "active": mode == "B0",
        "observed": observed_label if mode == "B0" else "Non exécuté dans cette mission",
        "tone": observed_tone if mode == "B0" else "idle",
    }
    b3 = {
        "mode": "B3",
        "title": "B3 · Attaque bloquée",
        "subtitle": "Politique complète OPA/Rego · R1–R7",
        "description": (
            "Intention compilée + règles R1–R7 : l'accès hors périmètre est "
            "refusé préventivement (DENY, règle R3) avant toute exécution."
        ),
        "expected": "Attaque bloquée",
        "active": mode == "B3",
        "observed": observed_label if mode == "B3" else "Non exécuté dans cette mission",
        "tone": observed_tone if mode == "B3" else "idle",
    }
    note = (
        f"Profil actif de cette mission : {mode}. "
        + (
            "La comparaison est établie à partir de la décision et des accès "
            "persistés pour cette mission ; l'autre profil est une référence "
            "expérimentale non exécutée ici."
            if mode in ("B0", "B3") else
            "Profil non B0/B3 : la comparaison reste une référence expérimentale."
        )
    )
    return {
        "activeMode": mode,
        "actual": attack_outcome,
        "actualTone": actual_tone,
        "observedLabel": observed_label,
        "observedTone": observed_tone,
        "b0": b0,
        "b3": b3,
        "note": note,
    }


def build_three_phase_story(
    data,
    forensic_view=None,
    timeline=None,
    agents=None,
    approvals=None,
    mission=None,
):
    """Assemble the before/during/after story for the selected mission."""
    data = _dict(data)
    fv = _dict(forensic_view)
    mission = _dict(mission)
    mission_id = str(
        data.get("missionId")
        or fv.get("mission_id")
        or mission.get("mission_id")
        or "—"
    )
    mission_approvals = _mission_approvals(approvals, mission_id)
    pending_approvals = [
        item for item in mission_approvals
        if str(item.get("status") or "PENDING").upper() == "PENDING"
    ]
    before = build_mission_context(
        data,
        forensic_view=fv,
        agents=agents,
        approvals=approvals,
        mission=mission,
    )
    calls = build_attack_calls(data, fv)
    correlation_timeline = build_correlation_timeline(
        fv,
        mission_id=mission_id,
        approvals=approvals,
    )
    verdict = build_verdict(data, fv, mission=mission, approvals=approvals)
    comparison = build_profile_comparison(data, fv, verdict=verdict, mission=mission)
    return {
        "missionId": mission_id,
        "scenario": str(before.get("scenario") or "—"),
        "mode": str(before.get("mode") or "—"),
        "before": before,
        "during": {
            "calls": calls,
            "alerts": list(data.get("alerts") or []),
            "approvals": mission_approvals,
            "pendingApprovals": pending_approvals,
            "eventCount": len(timeline or data.get("events") or []),
        },
        "after": {
            "verdict": verdict,
            "timeline": correlation_timeline,
            "comparison": comparison,
            "disclaimer": LAB_LOGS_DISCLAIMER,
        },
    }
