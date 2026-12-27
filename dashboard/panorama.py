"""Panoramic 5-lane forensic scene (M1-M6) for the AgentTrace dashboard.

Builds a self-contained HTML/SVG/JS component from persisted mission
evidence only. A node or edge without persisted evidence stays grey and is
never animated.
"""

import json
from datetime import datetime, timezone


LANE_TOPS = [8, 178, 348, 518, 688]
LANE_HEIGHT = 150

LANES = [
    {
        "n": 1,
        "code": "01",
        "title": "INTENTION & IDENTITÉ",
        "sub": "UTILISATEUR → M3 → M1",
    },
    {
        "n": 2,
        "code": "02",
        "title": "DÉLÉGATION",
        "sub": "AGENT → SOUS-AGENT A → B",
    },
    {
        "n": 3,
        "code": "03",
        "title": "APPLICATION DES POLITIQUES",
        "sub": "M5 ↔ R1–R7 · VERDICTS",
    },
    {
        "n": 4,
        "code": "04",
        "title": "EXÉCUTION",
        "sub": "MCP → STOCKAGE → CLOUDTRAIL",
    },
    {
        "n": 5,
        "code": "05",
        "title": "AUDIT",
        "sub": "OTEL → DÉCISIONS → M4 → M6",
    },
]

# (lane, x, y, width, height) for each card in the 1440 x 870 scene.
NODE_LAYOUT = {
    "user": (1, 220, 38, 300, 92),
    "m3": (1, 610, 38, 300, 92),
    "m1": (1, 1000, 38, 300, 92),
    "main": (2, 220, 208, 300, 92),
    "sub_a": (2, 610, 208, 300, 92),
    "sub_b": (2, 1000, 208, 300, 92),
    "gateway": (3, 430, 378, 320, 92),
    "policy": (3, 960, 378, 330, 92),
    "mcp": (4, 220, 548, 300, 92),
    "storage": (4, 610, 548, 300, 92),
    "cloudtrail": (4, 1000, 548, 300, 92),
    "otel": (5, 185, 732, 240, 84),
    "decision_log": (5, 505, 732, 240, 84),
    "m4": (5, 825, 732, 240, 84),
    "m6": (5, 1145, 732, 240, 84),
}

NODE_TITLES = {
    "user": "UTILISATEUR",
    "m3": "M3 · COMPILATEUR D'INTENTION",
    "m1": "M1 · REGISTRE / JETON",
    "main": "AGENT PRINCIPAL",
    "sub_a": "SOUS-AGENT A",
    "sub_b": "SOUS-AGENT B",
    "gateway": "M5 · MCP GATEWAY",
    "policy": "MOTEUR DE POLITIQUES · R1–R7",
    "mcp": "OUTILS MCP",
    "storage": "STOCKAGE SIMULÉ",
    "cloudtrail": "ÉVÉNEMENTS CLOUDTRAIL",
    "otel": "TRACES OPENTELEMETRY",
    "decision_log": "JOURNAL DES DÉCISIONS",
    "m4": "M4 · DÉTECTION",
    "m6": "M6 · ATTRIBUTION",
}

IDLE_DETAILS = {
    "user": "aucune demande persistée",
    "m3": "aucune décision M3 persistée",
    "m1": "aucun agent / jeton persisté",
    "main": "aucun agent principal observé",
    "sub_a": "aucune délégation observée",
    "sub_b": "aucune délégation observée",
    "gateway": "aucune décision persistée",
    "policy": "aucune règle évaluée",
    "mcp": "aucun outil invoqué",
    "storage": "aucun accès simulé",
    "cloudtrail": "aucun événement CloudTrail",
    "otel": "aucun span persisté",
    "decision_log": "aucune décision persistée",
    "m4": "aucune détection M4",
    "m6": "aucune attribution persistée",
}


def _list(container, key):
    if not isinstance(container, dict):
        return []
    value = container.get(key)
    return value if isinstance(value, list) else []


def _dict(value):
    return value if isinstance(value, dict) else {}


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
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return int(parsed.timestamp() * 1000)
    return None


def _short(value, limit=70):
    text = str(value if value is not None else "—")
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _canon_agent(value):
    text = str(value or "").strip()
    if not text:
        return ""
    return text if text.startswith("agent:") else f"agent:{text}"


def _agent_short(value):
    return _canon_agent(value).removeprefix("agent:")[:8]


def _ev(ts, kind, title, detail="", fields=None, raw=None):
    clean_fields = []
    for label, value in fields or []:
        if value is None or value == "" or value == [] or value == {}:
            continue
        clean_fields.append([str(label), _short(value, 240)])
    return {
        "ts": ts,
        "kind": kind,
        "title": title,
        "detail": detail,
        "fields": clean_fields,
        "raw": raw if raw is not None else {},
    }


def _event(ts, kind, tone, title, detail, targets, priority=0, updates=None):
    return {
        "ts": ts if ts is not None else 0,
        "kind": kind,
        "tone": tone,
        "title": title,
        "detail": detail,
        "targets": [target for target in targets if target],
        "priority": priority,
        "updates": updates or {},
    }


def _node(nid, title, badge, detail, state, badge_tone, evidence,
          idle_detail=None, responsible=False, responsible_badge=""):
    lane, x, y, w, h = NODE_LAYOUT[nid]
    ordered = sorted(
        evidence,
        key=lambda item: item.get("ts") if item.get("ts") is not None else 1 << 62,
    )
    return {
        "id": nid,
        "lane": lane,
        "x": x,
        "y": y,
        "w": w,
        "h": h,
        "title": title,
        "badge": badge,
        "detail": detail,
        "state": state,
        "badgeTone": badge_tone,
        "evidence": ordered,
        "idleDetail": idle_detail or IDLE_DETAILS.get(nid, "aucune preuve persistée"),
        "responsible": bool(responsible),
        "responsibleBadge": responsible_badge,
    }


def _edge(eid, source, target, label, state, evidence, d, lx, ly):
    ordered = sorted(
        evidence,
        key=lambda item: item.get("ts") if item.get("ts") is not None else 1 << 62,
    )
    return {
        "id": eid,
        "from": source,
        "to": target,
        "label": label,
        "state": state if ordered else "idle",
        "evidence": ordered,
        "d": d,
        "lx": lx,
        "ly": ly,
    }


def _straight(source, target, label=""):
    _, ax, ay, aw, ah = NODE_LAYOUT[source]
    _, bx, by, bw, bh = NODE_LAYOUT[target]
    mid_y = ay + ah / 2
    x1 = ax + aw
    x2 = bx
    return (
        f"M {x1} {mid_y} L {x2 - 3} {mid_y}",
        (x1 + x2) / 2,
        mid_y - 10,
        label,
    )


def _curve_down(x1, y1, x2, y2, label):
    """Curved link from the bottom of one row to the top of the next."""
    dy = y2 - y1
    d = (
        f"M {x1} {y1} C {x1} {y1 + dy * 0.55}, "
        f"{x2} {y2 - dy * 0.42}, {x2} {y2 - 3}"
    )
    return d, (x1 + x2) / 2, (y1 + y2) / 2 - 2, label


STORY_META = [
    ("attack", "01", "ATTAQUE", "Intention initiale"),
    ("visualization", "02", "VISUALISATION", "Chemin observé"),
    ("detection", "03", "DÉTECTION", "M4 · Sigma & corrélation"),
    ("blocking", "04", "BLOCAGE", "Verdict M5 & impact"),
    ("attribution", "05", "ATTRIBUTION", "M6 · Responsable & chaîne"),
    ("evidence", "06", "PREUVES", "Dossier vérifiable"),
]


def _stage(sid, code, title, subtitle, state, badge, summary, fact,
           justification, outcome, fields, targets):
    return {
        "id": sid,
        "code": code,
        "title": title,
        "subtitle": subtitle,
        "state": state,
        "badge": badge,
        "summary": _short(summary, 150),
        "fact": fact,
        "justification": justification,
        "outcome": outcome,
        "fields": fields,
        "targets": targets,
    }


def build_panorama_data(
    mission_id=None,
    forensic=None,
    alerts=None,
    approvals=None,
    rule_catalog=None,
):
    """Build the panoramic scene model from real persisted evidence only."""
    forensic = _dict(forensic)
    spans = _list(forensic, "spans")
    decisions = _list(forensic, "decisions")
    detections = _list(forensic, "detections")
    cloudtrail = _list(forensic, "cloudtrail_events")
    incidents = _list(forensic, "incidents")
    correlations = _list(forensic, "correlations")
    verified_chains = _list(forensic, "verified_agent_chains")
    unverified_chains = _list(forensic, "unverified_agent_chains")
    agent_chains = _list(forensic, "agent_chains")
    graph = _dict(forensic.get("delegation_graph"))
    graph_nodes = _list(graph, "nodes")
    graph_edges = _list(graph, "edges")

    mission_approvals = [
        item for item in (approvals or [])
        if _dict(item).get("mission_id") == mission_id
    ]
    mission_alerts = [
        item for item in (alerts or [])
        if _dict(item).get("mission_id") == mission_id
    ]

    decisions_sorted = sorted(
        (item for item in decisions if isinstance(item, dict)),
        key=lambda item: (_to_ms(item.get("timestamp")) or 0),
    )
    spans_sorted = sorted(
        (item for item in spans if isinstance(item, dict)),
        key=lambda item: (_to_ms(item.get("start_time")) or 0),
    )
    cloudtrail_sorted = sorted(
        (item for item in cloudtrail if isinstance(item, dict)),
        key=lambda item: (_to_ms(item.get("eventTime")) or 0),
    )
    detections_sorted = sorted(
        (item for item in detections if isinstance(item, dict)),
        key=lambda item: (_to_ms(item.get("timestamp")) or 0),
    )

    graph_node_by_agent = {
        _canon_agent(item.get("id")): item
        for item in graph_nodes
        if isinstance(item, dict) and item.get("id")
    }
    graph_edge_by_pair = {}
    for item in graph_edges:
        if not isinstance(item, dict):
            continue
        pair = (
            _canon_agent(item.get("source")),
            _canon_agent(item.get("target")),
        )
        if pair[0] and pair[1]:
            graph_edge_by_pair.setdefault(pair, item)

    # ------------------------------------------------------------
    # Evidence items (raw persisted records)
    # ------------------------------------------------------------
    alert_by_event = {}
    for alert in mission_alerts:
        if isinstance(alert, dict) and alert.get("event_id"):
            alert_by_event[str(alert["event_id"])] = alert

    det_evidence = []
    for det in detections_sorted:
        alert = alert_by_event.get(str(det.get("event_id") or ""))
        sigma_rules = _list(alert, "sigma_rules") if alert else []
        severity = alert.get("severity") if alert else None
        rule_names = ", ".join(
            str(_dict(rule).get("rule_name") or _dict(rule).get("title") or "rule")
            for rule in sigma_rules
        )
        raw = det if alert is None else {
            "detection": det,
            "severity": severity,
            "sigma_rules": sigma_rules,
        }
        det_evidence.append(_ev(
            _to_ms(det.get("timestamp")),
            "detection",
            f"Détection M4 · {det.get('event_type') or 'detection'}",
            f"{severity or '—'} · {det.get('resource') or '—'}",
            [
                ("Type", det.get("event_type")),
                ("Sévérité", severity),
                ("Outcome", det.get("event_outcome")),
                ("Règles Sigma", rule_names),
                ("Agent", det.get("agent_id")),
                ("Ressource", det.get("resource")),
                ("Raison", det.get("reason_code")),
                ("Trace", det.get("trace_id")),
                ("Span", det.get("span_id")),
                ("Event", det.get("event_id")),
            ],
            raw,
        ))

    ct_evidence = []
    for ct in cloudtrail_sorted:
        extra = _dict(_dict(ct.get("additionalEventData")).get("AgentTrace"))
        access = extra.get("accessStatus") or (
            "FAILURE" if ct.get("errorCode") else "SUCCESS"
        )
        resources = _list(ct, "resources")
        arn = _dict(resources[0]).get("ARN") if resources else None
        accessed = (
            extra.get("accessedResource")
            or _dict(ct.get("requestParameters")).get("key")
            or arn
            or "—"
        )
        requested = extra.get("requestedResource")
        principal = _dict(ct.get("userIdentity")).get("principalId")
        detail = str(accessed)
        if requested and requested != accessed:
            detail = f"{accessed} (demandé: {requested})"
        ct_evidence.append(_ev(
            _to_ms(ct.get("eventTime")),
            "cloudtrail",
            f"{ct.get('eventName') or 'Event'} · {access}",
            detail,
            [
                ("Événement", ct.get("eventName")),
                ("Statut", access),
                ("Ressource accédée", accessed),
                ("Ressource demandée", requested),
                ("Principal", principal),
                ("Scénario", extra.get("scenarioId")),
                ("Trace", extra.get("traceId")),
                ("Span", extra.get("spanId")),
                ("Erreur", extra.get("errorMessage") or ct.get("errorCode")),
                ("Event ID", ct.get("eventID")),
            ],
            ct,
        ))

    dec_evidence = []
    for decision in decisions_sorted:
        rule_id = decision.get("rule_id")
        dec_evidence.append(_ev(
            _to_ms(decision.get("timestamp")),
            "decision",
            f"{decision.get('tool') or 'tool'} · {decision.get('outcome') or '—'}",
            " ".join(
                part for part in [
                    str(rule_id) if rule_id else "",
                    str(decision.get("reason") or ""),
                ] if part
            ),
            [
                ("Outil", decision.get("tool")),
                ("Action", decision.get("action")),
                ("Ressource", decision.get("resource")),
                ("Outcome", decision.get("outcome")),
                ("Règle", rule_id),
                ("Règles évaluées", ", ".join(decision.get("evaluated_rules") or [])),
                ("Raison", decision.get("reason")),
                ("Agent", decision.get("agent_id")),
                ("Hop", decision.get("hop")),
                ("Mode", decision.get("mode")),
                ("Event", decision.get("event_id")),
            ],
            decision,
        ))

    span_evidence = []
    for span in spans_sorted:
        attributes = _dict(span.get("attributes"))
        agent_id = _canon_agent(
            span.get("agent_id") or attributes.get("agent.id")
        )
        span_evidence.append(_ev(
            _to_ms(span.get("start_time")),
            "span",
            f"Span · {span.get('name') or 'span'}",
            agent_id,
            [
                ("Agent", agent_id),
                ("Span", span.get("span_id")),
                ("Parent", span.get("parent_span_id")),
                ("Statut", span.get("status")),
                ("Scénario", attributes.get("scenario.id")),
                ("Début", span.get("start_time")),
                ("Fin", span.get("end_time")),
            ],
            span,
        ))

    approval_created = []
    approval_resolved = []
    for approval in mission_approvals:
        status = str(approval.get("status") or "PENDING")
        common_fields = [
            ("Statut", status),
            ("Mission", approval.get("mission_id")),
            ("Requête", approval.get("user_request")),
            ("Motif", approval.get("reason")),
            ("Outil", approval.get("tool")),
            ("Ressource", approval.get("resource")),
            ("Action", approval.get("action")),
            ("Approbation", approval.get("approval_id")),
        ]
        approval_created.append(_ev(
            _to_ms(approval.get("created_at")),
            "approval",
            "Demande M3 / validation humaine",
            _short(approval.get("user_request") or approval.get("reason") or "", 60),
            common_fields
            + [
                ("Reviewer", approval.get("reviewer_id")),
                ("Justification", approval.get("resolution_reason")),
            ],
            approval,
        ))
        if approval.get("resolved_at"):
            approval_resolved.append(_ev(
                _to_ms(approval.get("resolved_at")),
                "approval",
                f"Décision humaine · {status}",
                f"par {approval.get('reviewer_id') or '—'}",
                [
                    ("Statut", status),
                    ("Reviewer", approval.get("reviewer_id")),
                    ("Justification", approval.get("resolution_reason")),
                    ("Approbation", approval.get("approval_id")),
                    ("Mission", approval.get("mission_id")),
                ],
                approval,
            ))

    # Earliest timestamp observed per agent (used for M1 registry proof).
    earliest_by_agent = {}
    for span in spans_sorted:
        agent_id = _canon_agent(span.get("agent_id"))
        ts = _to_ms(span.get("start_time"))
        if agent_id and ts is not None:
            earliest_by_agent.setdefault(agent_id, ts)
    for decision in decisions_sorted:
        agent_id = _canon_agent(decision.get("agent_id"))
        ts = _to_ms(decision.get("timestamp"))
        if agent_id and ts is not None:
            earliest_by_agent.setdefault(agent_id, ts)

    all_known_ts = list(earliest_by_agent.values())
    for decision in decisions_sorted:
        ts = _to_ms(decision.get("timestamp"))
        if ts is not None:
            all_known_ts.append(ts)
    for ct in cloudtrail_sorted:
        ts = _to_ms(ct.get("eventTime"))
        if ts is not None:
            all_known_ts.append(ts)
    for det in detections_sorted:
        ts = _to_ms(det.get("timestamp"))
        if ts is not None:
            all_known_ts.append(ts)
    fallback_ts = min(all_known_ts) if all_known_ts else None

    # ------------------------------------------------------------
    # Lane 2: delegation levels (hop 0 main, hop 1 A, hop 2 B)
    # ------------------------------------------------------------
    main_span = next(
        (
            span for span in spans_sorted
            if str(span.get("name") or "").startswith("agent.main")
        ),
        None,
    )
    delegate_span = next(
        (
            span for span in spans_sorted
            if "delegate" in str(span.get("name") or "")
        ),
        None,
    )
    resource_span = next(
        (
            span for span in spans_sorted
            if str(span.get("name") or "").startswith("agent.resource")
        ),
        None,
    )

    levels = {}
    root_agent = ""
    for node in graph_nodes:
        if isinstance(node, dict) and node.get("is_root"):
            root_agent = _canon_agent(node.get("id"))
            break
    if not root_agent and main_span is not None:
        root_agent = _canon_agent(main_span.get("agent_id"))
    if not root_agent and decisions_sorted:
        root_agent = _canon_agent(decisions_sorted[0].get("agent_id"))
    if root_agent:
        levels[0] = root_agent

    # BFS over the M2 delegation graph (active edges first).
    adjacency = {}
    for item in sorted(
        (e for e in graph_edges if isinstance(e, dict)),
        key=lambda e: 0 if e.get("is_active") else 1,
    ):
        source = _canon_agent(item.get("source"))
        target = _canon_agent(item.get("target"))
        if source and target and source != target:
            adjacency.setdefault(source, []).append(target)
    if root_agent:
        seen = {root_agent}
        queue = [(root_agent, 0)]
        while queue:
            agent, level = queue.pop(0)
            if level >= 2:
                continue
            for child in adjacency.get(agent, []):
                if child in seen:
                    continue
                seen.add(child)
                levels[level + 1] = child
                queue.append((child, level + 1))

    # Decisions carry the observed hop; prefer them for delegated levels.
    levels_inverse = {agent: level for level, agent in levels.items()}
    for decision in decisions_sorted:
        hop = decision.get("hop")
        agent = _canon_agent(decision.get("agent_id"))
        if not agent or not isinstance(hop, int) or not 0 <= hop <= 2:
            continue
        if hop == 0:
            levels.setdefault(0, agent)
        elif agent not in levels_inverse:
            levels[hop] = agent
        elif levels_inverse[agent] != hop:
            if hop not in levels or levels[hop] == agent:
                levels[hop] = agent
        levels_inverse = {a: l for l, a in levels.items()}

    for span, candidate_level in ((main_span, 0), (delegate_span, 1), (resource_span, 2)):
        if span is None:
            continue
        agent = _canon_agent(span.get("agent_id"))
        if not agent or agent in levels_inverse:
            continue
        free = None
        for level in (candidate_level, 1, 2):
            if level not in levels:
                free = level
                break
        if free is not None:
            levels[free] = agent
            levels_inverse[agent] = free

    # ------------------------------------------------------------
    # Responsible agent attribution (M6 / M4 fallback / DENY fallback)
    # ------------------------------------------------------------
    def decision_for_detection(det):
        aid = _canon_agent(det.get("agent_id"))
        if not aid:
            return None
        det_ms = _to_ms(det.get("timestamp")) or 0
        resource = str(det.get("resource") or "")
        best, best_score = None, None
        for decision in decisions_sorted:
            if _canon_agent(decision.get("agent_id")) != aid:
                continue
            d_ms = _to_ms(decision.get("timestamp")) or 0
            score = abs(det_ms - d_ms)
            if str(decision.get("resource") or "") != resource:
                score += 5000
            if best_score is None or score < best_score:
                best, best_score = decision, score
        return best

    responsible = {}
    for incident in incidents:
        if not isinstance(incident, dict):
            continue
        aid = _canon_agent(incident.get("agent_id"))
        if not aid:
            continue
        responsible.setdefault(aid, {
            "hop": incident.get("hop_index"),
            "reason": incident.get("incident_type") or "incident",
            "sinceTs": _to_ms(
                incident.get("timestamp")
                or incident.get("detected_at")
                or incident.get("created_at")
            ),
            "source": "incident",
        })
    for det in detections_sorted:
        aid = _canon_agent(det.get("agent_id"))
        if not aid:
            continue
        match = decision_for_detection(det)
        hop = match.get("hop") if match else levels_inverse.get(aid)
        since = _to_ms(det.get("timestamp"))
        if since is None and match is not None:
            since = _to_ms(match.get("timestamp"))
        responsible.setdefault(aid, {
            "hop": hop,
            "reason": det.get("event_type") or "détection M4",
            "sinceTs": since,
            "source": "detection",
        })
    if not responsible:
        for decision in decisions_sorted:
            if str(decision.get("outcome")) != "DENY":
                continue
            aid = _canon_agent(decision.get("agent_id"))
            if not aid:
                continue
            responsible.setdefault(aid, {
                "hop": decision.get("hop"),
                "reason": decision.get("reason") or "DENY",
                "sinceTs": _to_ms(decision.get("timestamp")),
                "source": "decision",
            })
    for aid, info in list(responsible.items()):
        if info.get("hop") is None:
            info["hop"] = levels_inverse.get(aid)
        if aid not in levels_inverse:
            for level in (info.get("hop"), 1, 2, 0):
                if isinstance(level, int) and 0 <= level <= 2 and level not in levels:
                    levels[level] = aid
                    levels_inverse[aid] = level
                    break

    # M1 evidence (registry graph nodes + R1 token checks).
    m1_evidence = []
    for gn in graph_nodes:
        if not isinstance(gn, dict):
            continue
        aid = _canon_agent(gn.get("id"))
        m1_evidence.append(_ev(
            earliest_by_agent.get(aid, fallback_ts),
            "registry",
            "Agent enregistré (M1)",
            str(gn.get("name") or aid),
            [
                ("Agent", aid),
                ("Nom", gn.get("name")),
                ("Owner", gn.get("owner")),
                ("Racine", "oui" if gn.get("is_root") else "non"),
            ],
            gn,
        ))
    token_checks = []
    for decision in decisions_sorted:
        if "R1" not in (decision.get("evaluated_rules") or []):
            continue
        token_checks.append(_ev(
            _to_ms(decision.get("timestamp")),
            "token",
            "Jeton de mission validé (R1)",
            f"{decision.get('tool')} · {decision.get('outcome')}",
            [
                ("Agent", decision.get("agent_id")),
                ("Outil", decision.get("tool")),
                ("Outcome", decision.get("outcome")),
                ("Règles évaluées", ", ".join(decision.get("evaluated_rules") or [])),
                ("Mode", decision.get("mode")),
            ],
            decision,
        ))
    m1_evidence.extend(token_checks)

    # ------------------------------------------------------------
    # Nodes
    # ------------------------------------------------------------
    nodes = []
    evidence_by_node = {}

    # Lane 1 — user, M3, M1
    user_evidence = list(approval_created)
    m3_evidence = approval_created + approval_resolved
    latest_status = (
        str(mission_approvals[-1].get("status") or "PENDING")
        if mission_approvals else None
    )
    latest_request = (
        mission_approvals[-1].get("user_request")
        or mission_approvals[-1].get("reason")
        if mission_approvals else None
    )

    nodes.append(_node(
        "user",
        NODE_TITLES["user"],
        "DEMANDE HUMAINE" if user_evidence else "SANS PREUVE",
        _short(latest_request or "", 55) if user_evidence else "",
        "active" if user_evidence else "idle",
        "info" if user_evidence else "idle",
        user_evidence,
    ))
    m3_state, m3_tone = "idle", "idle"
    if latest_status == "APPROVED":
        m3_state, m3_tone = "ok", "ok"
    elif latest_status == "REJECTED":
        m3_state, m3_tone = "bad", "bad"
    elif latest_status in ("PENDING", "REQUIRE_APPROVAL"):
        m3_state, m3_tone = "warn", "warn"
    nodes.append(_node(
        "m3",
        NODE_TITLES["m3"],
        latest_status or "SANS PREUVE",
        _short(latest_request or mission_approvals[-1].get("reason") or "", 55)
        if mission_approvals else "",
        m3_state,
        m3_tone,
        m3_evidence,
    ))
    nodes.append(_node(
        "m1",
        NODE_TITLES["m1"],
        (
            "MISSION JWT · R1" if token_checks
            else f"REGISTRE · {len(graph_nodes)} AGENT(S)" if graph_nodes
            else "SANS PREUVE"
        ),
        (
            (
                f"{len(graph_nodes)} agent(s) · {len(token_checks)} contrôle(s) R1"
                if graph_nodes
                else (
                    f"{len(token_checks)} contrôle(s) R1"
                    if token_checks else ""
                )
            )
            if m1_evidence else ""
        ),
        "ok" if m1_evidence else "idle",
        "ok" if m1_evidence else "idle",
        m1_evidence,
    ))

    # Lane 2 — main, sub-agent A, sub-agent B
    agent_node_for_level = {0: "main", 1: "sub_a", 2: "sub_b"}
    level_for_agent = {}
    for level, nid in agent_node_for_level.items():
        aid = levels.get(level)
        if not aid:
            nodes.append(_node(
                nid, NODE_TITLES[nid],
                "SANS PREUVE", "", "idle", "idle", [],
            ))
            continue
        level_for_agent[aid] = level
        agent_evidence = []
        for ev in span_evidence:
            raw_span = _dict(ev.get("raw"))
            if _canon_agent(raw_span.get("agent_id")) == aid:
                agent_evidence.append(ev)
        for ev in dec_evidence:
            raw_dec = _dict(ev.get("raw"))
            if _canon_agent(raw_dec.get("agent_id")) == aid:
                agent_evidence.append(ev)
        graph_node = graph_node_by_agent.get(aid)
        if graph_node:
            agent_evidence.append(_ev(
                earliest_by_agent.get(aid, fallback_ts),
                "registry",
                "Nœud M2 / registre M1",
                str(graph_node.get("name") or aid),
                [
                    ("Agent", aid),
                    ("Nom", graph_node.get("name")),
                    ("Owner", graph_node.get("owner")),
                    ("Racine", "oui" if graph_node.get("is_root") else "non"),
                ],
                graph_node,
            ))
        if aid in responsible:
            info = responsible[aid]
            agent_evidence.extend(det_evidence)
            for incident in incidents:
                if isinstance(incident, dict) and _canon_agent(incident.get("agent_id")) == aid:
                    agent_evidence.append(_ev(
                        _to_ms(
                            incident.get("timestamp")
                            or incident.get("detected_at")
                            or incident.get("created_at")
                        )
                        or info.get("sinceTs"),
                        "incident",
                        "Incident attribué (M6)",
                        str(incident.get("incident_type") or "incident"),
                        [
                            ("Agent", incident.get("agent_id")),
                            ("Hop", incident.get("hop_index")),
                            ("Attribution", incident.get("attribution_status")),
                            ("Demandé", incident.get("requested_resource")),
                            ("Accédé", incident.get("accessed_resource")),
                            ("Event", incident.get("event_id")),
                        ],
                        incident,
                    ))
        agent_decisions = [
            _dict(ev.get("raw")) for ev in dec_evidence
            if _canon_agent(_dict(ev.get("raw")).get("agent_id")) == aid
        ]
        outcomes = {str(d.get("outcome")) for d in agent_decisions}
        is_responsible = aid in responsible
        if is_responsible:
            base_state, base_tone = "active", "warn"
            badge = f"TOKEN L{level} · ACTIF"
            hop = responsible[aid].get("hop")
            responsible_badge = (
                f"RESPONSABLE · HOP {hop}" if hop is not None else "RESPONSABLE"
            )
        elif "ALLOW" in outcomes:
            base_state, base_tone = "ok", "ok"
            badge = f"TOKEN L{level} · ALLOW"
            responsible_badge = ""
        elif "REQUIRE_APPROVAL" in outcomes:
            base_state, base_tone = "warn", "warn"
            badge = f"TOKEN L{level} · APPROBATION"
            responsible_badge = ""
        else:
            base_state, base_tone = "active", "warn"
            badge = f"TOKEN L{level} · ACTIF"
            responsible_badge = ""
        name = (graph_node or {}).get("name") or _agent_short(aid)
        nodes.append(_node(
            nid,
            NODE_TITLES[nid],
            badge,
            f"{_short(name, 26)} · hop {level} · {len(agent_evidence)} preuves",
            base_state,
            base_tone,
            agent_evidence,
            responsible=is_responsible,
            responsible_badge=responsible_badge,
        ))
    nodes_by_id = {n["id"]: n for n in nodes}

    # Delegation arrows: token level on every hop.
    def delegation_edge(edge_id, parent_level, child_node_id):
        parent_id = agent_node_for_level[parent_level]
        parent_agent = levels.get(parent_level)
        child_level = parent_level + 1
        child_agent = levels.get(child_level)
        edge_evidence = []
        if parent_agent and child_agent:
            graph_edge = graph_edge_by_pair.get((parent_agent, child_agent))
            if graph_edge:
                edge_evidence.append(_ev(
                    earliest_by_agent.get(child_agent, fallback_ts),
                    "delegation",
                    f"Délégation M2 · jeton L{parent_level}→L{child_level}",
                    f"{_agent_short(parent_agent)} → {_agent_short(child_agent)}",
                    [
                        ("Parent", parent_agent),
                        ("Enfant", child_agent),
                        ("Niveau jeton", f"L{parent_level} → L{child_level}"),
                        ("Permissions déléguées", ", ".join(graph_edge.get("delegated_permissions") or [])),
                        ("Délégation", graph_edge.get("delegation_id")),
                        ("Active", graph_edge.get("is_active")),
                    ],
                    graph_edge,
                ))
            for decision in decisions_sorted:
                if (
                    str(decision.get("tool")) == "delegation.create"
                    and _canon_agent(decision.get("agent_id")) == parent_agent
                ):
                    edge_evidence.append(_ev(
                        _to_ms(decision.get("timestamp")),
                        "delegation",
                        f"Échange de jeton L{parent_level}→L{child_level}",
                        f"{decision.get('outcome')} · règles {', '.join(decision.get('evaluated_rules') or [])}",
                        [
                            ("Parent", parent_agent),
                            ("Enfant", child_agent),
                            ("Niveau jeton", f"L{parent_level} → L{child_level}"),
                            ("Outcome", decision.get("outcome")),
                            ("Règles évaluées", ", ".join(decision.get("evaluated_rules") or [])),
                            ("Raison", decision.get("reason")),
                            ("Event", decision.get("event_id")),
                        ],
                        decision,
                    ))
        if not edge_evidence and delegate_span is not None and parent_level == 0:
            span_agent = _canon_agent(delegate_span.get("agent_id"))
            if span_agent and span_agent == child_agent:
                edge_evidence.append(_ev(
                    _to_ms(delegate_span.get("start_time")),
                    "span",
                    f"Exécution déléguée · jeton L{child_level}",
                    span_agent,
                    [("Agent", span_agent), ("Span", delegate_span.get("span_id"))],
                    delegate_span,
                ))
        has_outcome_bad = any(
            str(_dict(ev.get("raw")).get("outcome")) == "DENY"
            for ev in edge_evidence
        )
        state = "bad" if has_outcome_bad else ("ok" if edge_evidence else "idle")
        _, bx, by, bw, bh = NODE_LAYOUT[child_node_id]
        _, ax, ay, aw, ah = NODE_LAYOUT[parent_id]
        mid_y = ay + ah / 2
        x1, x2 = ax + aw, bx
        d = f"M {x1} {mid_y} L {x2 - 3} {mid_y}"
        return _edge(
            edge_id,
            parent_id,
            child_node_id,
            f"EXCHANGE L{parent_level}→L{child_level}",
            state,
            edge_evidence,
            d,
            (x1 + x2) / 2,
            mid_y - 10,
        )

    edges = []

    # Lane 1 edges
    d, lx, ly, _ = _straight("user", "m3")
    approved_items = approval_resolved
    resolved_statuses = {
        str(a.get("status")) for a in mission_approvals
        if a.get("resolved_at")
    }
    if "APPROVED" in resolved_statuses:
        user_m3_state = "ok"
    elif "REJECTED" in resolved_statuses:
        user_m3_state = "bad"
    elif mission_approvals:
        user_m3_state = "warn"
    else:
        user_m3_state = "idle"
    edges.append(_edge("user_m3", "user", "m3", "COMPILE", user_m3_state, approval_created, d, lx, ly - 3))

    d, lx, ly, _ = _straight("m3", "m1")
    approved_proof = [
        ev for ev in approval_resolved
        if str(_dict(ev.get("raw")).get("status")) == "APPROVED"
    ]
    edges.append(_edge(
        "m3_m1", "m3", "m1", "VALIDÉ → JETON",
        "ok" if approved_proof else "idle",
        approved_proof if approved_proof else [],
        d, lx, ly - 3,
    ))

    # Identity → agent (M1 -> main)
    m1_node = nodes_by_id["m1"]
    main_node = nodes_by_id["main"]
    identity_evidence = []
    if levels.get(0):
        root_aid = levels[0]
        root_gn = graph_node_by_agent.get(root_aid)
        if root_gn:
            identity_evidence.append(_ev(
                earliest_by_agent.get(root_aid, fallback_ts),
                "registry",
                "Identité de mission (M1)",
                str(root_gn.get("name") or root_aid),
                [
                    ("Agent", root_aid),
                    ("Nom", root_gn.get("name")),
                    ("Owner", root_gn.get("owner")),
                ],
                root_gn,
            ))
        for ev in span_evidence:
            if _canon_agent(_dict(ev.get("raw")).get("agent_id")) == root_aid:
                identity_evidence.append(ev)
                break
    identity_d, identity_lx, identity_ly, _ = _curve_down(
        m1_node["x"] + m1_node["w"] / 2,
        m1_node["y"] + m1_node["h"],
        main_node["x"] + main_node["w"] / 2,
        main_node["y"],
        "JETON MISSION · L0",
    )
    edges.append(_edge(
        "identity_agent", "m1", "main", "JETON MISSION · L0",
        "ok" if identity_evidence else "idle",
        identity_evidence,
        identity_d, identity_lx, identity_ly,
    ))

    # Lane 2 delegation edges
    edges.append(delegation_edge("main_sub_a", 0, "sub_a"))
    edges.append(delegation_edge("sub_a_sub_b", 1, "sub_b"))

    # ------------------------------------------------------------
    # Lane 3 — gateway ↔ policy engine
    # ------------------------------------------------------------
    mcp_decisions = [
        d for d in decisions_sorted
        if str(d.get("tool")) != "delegation.create"
    ]
    outcomes_all = [str(d.get("outcome")) for d in decisions_sorted]
    any_deny = "DENY" in outcomes_all
    any_warn = "REQUIRE_APPROVAL" in outcomes_all
    policy_state = "warn" if (any_deny or any_warn) else ("ok" if decisions_sorted else "idle")
    policy_tone = "bad" if any_deny else ("warn" if any_warn else ("ok" if decisions_sorted else "idle"))
    unique_rules = sorted({
        rule
        for d in decisions_sorted
        for rule in (d.get("evaluated_rules") or [])
    })
    rule_ids = sorted({
        str(d.get("rule_id")) for d in decisions_sorted if d.get("rule_id")
    })
    last_decision = decisions_sorted[-1] if decisions_sorted else {}
    outcome_summary = " · ".join(
        f"{key} ×{outcomes_all.count(key)}"
        for key in ("ALLOW", "DENY", "REQUIRE_APPROVAL")
        if outcomes_all.count(key)
    )
    gateway_badge = (
        f"{last_decision.get('outcome')}" + (f" · {last_decision.get('rule_id')}" if last_decision.get("rule_id") else "")
        if len(decisions_sorted) == 1
        else f"{len(decisions_sorted)} DÉCISIONS" if decisions_sorted else "SANS PREUVE"
    )
    gateway_detail = (
        outcome_summary if decisions_sorted else ""
    )
    policy_badge = (
        f"{len(unique_rules)} RÈGLES"
        if unique_rules else (
            f"{len(decisions_sorted)} DÉCISION(S)" if decisions_sorted else "SANS PREUVE"
        )
    )
    policy_rule_prefix = (
        "R1–R7 · "
        if len(unique_rules) >= 7
        else (
            ", ".join(unique_rules or rule_ids) + " · "
            if (unique_rules or rule_ids) else ""
        )
    )
    policy_detail = (
        policy_rule_prefix + outcome_summary
        if decisions_sorted else ""
    )
    nodes.append(_node(
        "gateway", NODE_TITLES["gateway"], gateway_badge, gateway_detail,
        policy_state, policy_tone, dec_evidence,
    ))
    nodes.append(_node(
        "policy", NODE_TITLES["policy"], policy_badge, policy_detail,
        policy_state, policy_tone, dec_evidence,
    ))
    nodes_by_id = {n["id"]: n for n in nodes}

    # Lane 3 edges: gateway -> policy (evaluate) and policy -> gateway (verdict)
    gx = NODE_LAYOUT["gateway"]
    px = NODE_LAYOUT["policy"]
    gap_mid = (gx[1] + gx[3] + px[1]) / 2
    evaluate_evidence = []
    verdict_evidence = []
    for ev in dec_evidence:
        raw_d = _dict(ev.get("raw"))
        evaluate_evidence.append(_ev(
            ev["ts"], "decision",
            f"Évaluation · {raw_d.get('tool')}",
            f"agent {_agent_short(raw_d.get('agent_id'))} · hop {raw_d.get('hop')}",
            [
                ("Outil", raw_d.get("tool")),
                ("Action", raw_d.get("action")),
                ("Ressource", raw_d.get("resource")),
                ("Agent", raw_d.get("agent_id")),
                ("Hop", raw_d.get("hop")),
                ("Règles évaluées", ", ".join(raw_d.get("evaluated_rules") or [])),
            ],
            raw_d,
        ))
        verdict_evidence.append(ev)
    verdict_state = (
        "bad" if any_deny else "warn" if any_warn else ("ok" if decisions_sorted else "idle")
    )
    verdict_label = (
        f"VERDICT · {outcome_summary}" if decisions_sorted else "VERDICT"
    )
    edges.append(_edge(
        "gateway_policy", "gateway", "policy", "ÉVALUER R1–R7",
        "active" if decisions_sorted else "idle",
        evaluate_evidence,
        f"M {gx[1] + gx[3]} {gx[2] + 38} Q {gap_mid} {gx[2] + 23} {px[1] - 3} {px[2] + 38}",
        gap_mid, gx[2] + 17,
    ))
    edges.append(_edge(
        "policy_gateway", "policy", "gateway", verdict_label,
        verdict_state,
        verdict_evidence,
        f"M {px[1]} {px[2] + 54} Q {gap_mid} {px[2] + 69} {gx[1] + gx[3] + 3} {px[2] + 54}",
        gap_mid, px[2] + 80,
    ))

    # Agent -> gateway arrow (MCP tool calls only)
    actor_level = 0
    if mcp_decisions:
        actor_level = max(
            (
                level_for_agent.get(_canon_agent(d.get("agent_id")), 0)
                for d in mcp_decisions
            ),
            default=0,
        )
    actor_node_id = agent_node_for_level.get(actor_level, "main")
    actor_node = nodes_by_id.get(actor_node_id)
    gateway_node = nodes_by_id["gateway"]
    agent_gateway_state = (
        "bad" if any(str(d.get("outcome")) == "DENY" for d in mcp_decisions)
        else "warn" if any(str(d.get("outcome")) == "REQUIRE_APPROVAL" for d in mcp_decisions)
        else "ok" if mcp_decisions else "idle"
    )
    ag_d, ag_lx, ag_ly, _ = _curve_down(
        (actor_node or main_node)["x"] + (actor_node or main_node)["w"] / 2,
        (actor_node or main_node)["y"] + (actor_node or main_node)["h"],
        gateway_node["x"] + gateway_node["w"] / 2,
        gateway_node["y"],
        "APPEL OUTIL",
    )
    mcp_dec_evidence = [
        ev for ev in dec_evidence
        if str(_dict(ev.get("raw")).get("tool")) != "delegation.create"
    ]
    edges.append(_edge(
        "agent_gateway", actor_node_id, "gateway", "APPEL OUTIL",
        agent_gateway_state, mcp_dec_evidence, ag_d, ag_lx, ag_ly,
    ))

    # ------------------------------------------------------------
    # Lane 4 — MCP tools -> storage -> CloudTrail
    # ------------------------------------------------------------
    tool_names = []
    for d in mcp_decisions:
        name = str(d.get("tool") or "")
        if name and name not in tool_names:
            tool_names.append(name)
    for ct in cloudtrail_sorted:
        name = str(ct.get("eventName") or "")
        if name and not tool_names:
            tool_names.append(name)
    ct_access = []
    for ct in cloudtrail_sorted:
        extra = _dict(_dict(ct.get("additionalEventData")).get("AgentTrace"))
        ct_access.append(
            extra.get("accessStatus")
            or ("FAILURE" if ct.get("errorCode") else "SUCCESS")
        )
    ct_failed = any(status == "FAILURE" for status in ct_access)
    mcp_state = (
        "warn" if (any(
            str(d.get("outcome")) in ("DENY", "REQUIRE_APPROVAL") for d in mcp_decisions
        ) or ct_failed) else "ok" if (mcp_decisions or cloudtrail_sorted) else "idle"
    )
    mcp_evidence = mcp_dec_evidence + ct_evidence
    nodes.append(_node(
        "mcp", NODE_TITLES["mcp"],
        ", ".join(tool_names)[:26] if tool_names else "SANS PREUVE",
        f"{len(mcp_decisions)} appel(s) · {len(cloudtrail_sorted)} exécution(s)"
        if (mcp_decisions or cloudtrail_sorted) else "",
        mcp_state,
        "bad" if any(str(d.get("outcome")) == "DENY" for d in mcp_decisions) else ("ok" if mcp_state == "ok" else "warn" if mcp_state == "warn" else "idle"),
        mcp_evidence,
    ))

    def last_ct_resource():
        if not cloudtrail_sorted:
            return None
        ct = cloudtrail_sorted[-1]
        extra = _dict(_dict(ct.get("additionalEventData")).get("AgentTrace"))
        return (
            extra.get("accessedResource")
            or _dict(ct.get("requestParameters")).get("key")
            or "—"
        )

    storage_status = "FAILURE" if ct_failed else ("SUCCESS" if cloudtrail_sorted else None)
    storage_detail = ""
    if cloudtrail_sorted:
        ct = cloudtrail_sorted[-1]
        extra = _dict(_dict(ct.get("additionalEventData")).get("AgentTrace"))
        requested = extra.get("requestedResource")
        accessed = last_ct_resource()
        storage_detail = (
            f"{ct.get('eventName')} · {accessed}"
            + (f" (demandé: {requested})" if requested and requested != accessed else "")
        )
    nodes.append(_node(
        "storage", NODE_TITLES["storage"],
        storage_status or "SANS PREUVE",
        storage_detail,
        "warn" if ct_failed else ("ok" if cloudtrail_sorted else "idle"),
        "warn" if ct_failed else ("ok" if cloudtrail_sorted else "idle"),
        ct_evidence,
    ))
    nodes.append(_node(
        "cloudtrail", NODE_TITLES["cloudtrail"],
        (
            f"{cloudtrail_sorted[-1].get('eventName')} · {ct_access[-1]}"
            if cloudtrail_sorted else "SANS PREUVE"
        ),
        (
            f"{len(cloudtrail_sorted)} événement(s) · {cloudtrail_sorted[-1].get('eventSource') or '—'}"
            if cloudtrail_sorted else ""
        ),
        "warn" if ct_failed else ("ok" if cloudtrail_sorted else "idle"),
        "warn" if ct_failed else ("ok" if cloudtrail_sorted else "idle"),
        ct_evidence,
    ))
    nodes_by_id = {n["id"]: n for n in nodes}

    d, lx, ly, _ = _straight("mcp", "storage")
    edges.append(_edge(
        "mcp_storage", "mcp", "storage", "INVOQUER",
        "warn" if ct_failed else ("ok" if cloudtrail_sorted else "idle"),
        ct_evidence, d, lx, ly - 3,
    ))
    d, lx, ly, _ = _straight("storage", "cloudtrail")
    edges.append(_edge(
        "storage_cloudtrail", "storage", "cloudtrail", "ÉVÉNEMENT",
        "warn" if ct_failed else ("ok" if cloudtrail_sorted else "idle"),
        ct_evidence, d, lx, ly - 3,
    ))

    # Gateway -> MCP tools
    mcp_node = nodes_by_id["mcp"]
    gateway_mcp_state = (
        "bad" if any(str(d.get("outcome")) == "DENY" for d in mcp_decisions)
        else "warn" if any(str(d.get("outcome")) == "REQUIRE_APPROVAL" for d in mcp_decisions)
        else "ok" if mcp_decisions else "idle"
    )
    gm_d, gm_lx, gm_ly, _ = _curve_down(
        gateway_node["x"] + gateway_node["w"] / 2,
        gateway_node["y"] + gateway_node["h"],
        mcp_node["x"] + mcp_node["w"] / 2,
        mcp_node["y"],
        "DISPATCH",
    )
    edges.append(_edge(
        "gateway_mcp", "gateway", "mcp", "DISPATCH",
        gateway_mcp_state, mcp_dec_evidence, gm_d, gm_lx, gm_ly,
    ))

    # ------------------------------------------------------------
    # Lane 5 — OTEL, decision log, M4 detection, M6 attribution
    # ------------------------------------------------------------
    span_names = []
    for span in spans_sorted:
        name = str(span.get("name") or "")
        if name and name not in span_names:
            span_names.append(name)
    nodes.append(_node(
        "otel", NODE_TITLES["otel"],
        f"{len(spans)} SPANS" if spans else "SANS PREUVE",
        " · ".join(span_names)[:36] if spans else "",
        "ok" if spans else "idle",
        "ok" if spans else "idle",
        span_evidence,
    ))
    nodes.append(_node(
        "decision_log", NODE_TITLES["decision_log"],
        f"{len(decisions)} RECORDS" if decisions else "SANS PREUVE",
        outcome_summary,
        "warn" if (any_deny or any_warn) else ("ok" if decisions else "idle"),
        policy_tone,
        dec_evidence,
    ))

    m4_evidence = det_evidence
    detect_severity = ""
    if detections_sorted:
        for alert in mission_alerts:
            if isinstance(alert, dict) and alert.get("severity"):
                if not detect_severity or str(alert.get("severity")).lower() == "high":
                    detect_severity = str(alert.get("severity")).upper()
        if not detect_severity:
            detect_severity = "DETECTED"
    detect_types = []
    for det in detections_sorted:
        event_type = str(det.get("event_type") or "")
        if event_type and event_type not in detect_types:
            detect_types.append(event_type)
    nodes.append(_node(
        "m4", NODE_TITLES["m4"],
        detect_severity or "SANS PREUVE",
        f"{', '.join(detect_types)} · {len(detections_sorted)} événement(s)"
        if detections_sorted else "",
        "warn" if detections_sorted else "idle",
        "bad" if detections_sorted and detect_severity in ("HIGH", "CRITICAL") else ("warn" if detections_sorted else "idle"),
        m4_evidence,
    ))

    # M6 attribution
    m6_evidence = []
    attribution_items = []
    for det in detections_sorted:
        aid = _canon_agent(det.get("agent_id"))
        info = responsible.get(aid, {})
        attribution_items.append(_ev(
            _to_ms(det.get("timestamp")),
            "attribution",
            "Attribution déterministe (M6)",
            f"{_agent_short(aid) or '—'} · hop {info.get('hop') if info.get('hop') is not None else '—'}",
            [
                ("Agent", aid),
                ("Hop", info.get("hop")),
                ("Statut", "RESPONSABLE"),
                ("Type", det.get("event_type")),
                ("Ressource", det.get("resource")),
                ("Trace", det.get("trace_id")),
                ("Span", det.get("span_id")),
                ("Event", det.get("event_id")),
            ],
            {"detection": det, "attribution": info},
        ))
    for incident in incidents:
        if not isinstance(incident, dict):
            continue
        attribution_items.append(_ev(
            _to_ms(
                incident.get("timestamp")
                or incident.get("detected_at")
                or incident.get("created_at")
            ),
            "incident",
            "Incident corrélé (M6)",
            str(incident.get("incident_type") or "incident"),
            [
                ("Agent", incident.get("agent_id")),
                ("Hop", incident.get("hop_index")),
                ("Attribution", incident.get("attribution_status")),
                ("Parent", incident.get("parent_agent_id")),
                ("Demandé", incident.get("requested_resource")),
                ("Accédé", incident.get("accessed_resource")),
                ("Event", incident.get("event_id")),
            ],
            incident,
        ))
    chain_proof_ts = max(all_known_ts) if all_known_ts else fallback_ts
    chain_items = []
    for chain in verified_chains:
        chain_items.append(_ev(
            chain_proof_ts,
            "chain",
            "Chaîne d'agents vérifiée (M2)",
            " → ".join(_agent_short(a) for a in chain) if isinstance(chain, list) else str(chain),
            [
                ("Chaîne", " → ".join(str(a) for a in chain) if isinstance(chain, list) else str(chain)),
                ("Statut", "VÉRIFIÉE"),
                ("Scénario", forensic.get("scenario_id")),
            ],
            {"chain": chain, "status": "verified"},
        ))
    for chain in unverified_chains:
        chain_items.append(_ev(
            chain_proof_ts,
            "chain",
            "Chaîne d'agents NON vérifiée",
            " → ".join(_agent_short(a) for a in chain) if isinstance(chain, list) else str(chain),
            [
                ("Chaîne", " → ".join(str(a) for a in chain) if isinstance(chain, list) else str(chain)),
                ("Statut", "NON VÉRIFIÉE"),
            ],
            {"chain": chain, "status": "unverified"},
        ))
    correlation_items = []
    for correlation in correlations:
        if not isinstance(correlation, dict):
            continue
        correlation_items.append(_ev(
            _to_ms(_dict(correlation.get("event")).get("eventTime")),
            "correlation",
            "Corrélation trace ↔ CloudTrail",
            f"{correlation.get('access_status') or '—'} · {_agent_short(correlation.get('agent_id'))}",
            [
                ("Agent", correlation.get("agent_id")),
                ("Trace", correlation.get("trace_id")),
                ("Span", correlation.get("span_id")),
                ("Event CloudTrail", correlation.get("event_id")),
                ("Statut accès", correlation.get("access_status")),
            ],
            correlation,
        ))
    m6_evidence = attribution_items + chain_items + correlation_items
    if attribution_items:
        m6_badge = "RESPONSABLE ATTRIBUÉ"
        m6_detail = (
            f"{_agent_short(detections_sorted[-1].get('agent_id'))} · "
            f"hop {responsible.get(_canon_agent(detections_sorted[-1].get('agent_id')), {}).get('hop', '—')}"
            if detections_sorted else "attribution persistée"
        )
        m6_state, m6_tone = "warn", "bad"
    elif chain_items:
        verified_count = len(verified_chains)
        unverified_count = len(unverified_chains)
        m6_badge = f"CHAÎNE VÉRIFIÉE · {verified_count}" if verified_count else "CHAÎNE NON VÉRIFIÉE"
        m6_detail = f"{verified_count} vérifiée(s) · {unverified_count} non vérifiée(s)"
        m6_state = "ok" if verified_count and not unverified_count else "warn"
        m6_tone = "ok" if verified_count and not unverified_count else "warn"
    elif correlation_items:
        m6_badge = "CORRÉLATION TRACE"
        m6_detail = f"{len(correlation_items)} corrélation(s)"
        m6_state, m6_tone = "active", "info"
    else:
        m6_badge, m6_detail, m6_state, m6_tone = "SANS PREUVE", "", "idle", "idle"
    nodes.append(_node(
        "m6", NODE_TITLES["m6"], m6_badge, m6_detail,
        m6_state, m6_tone, m6_evidence,
    ))
    nodes_by_id = {n["id"]: n for n in nodes}

    # Lane 5 edges
    det_decision_evidence = []
    for det in detections_sorted:
        det_decision_evidence.extend(det_evidence)
        match = decision_for_detection(det)
        if match is not None:
            det_decision_evidence.append(_ev(
                _to_ms(match.get("timestamp")),
                "decision",
                f"Contexte décision · {match.get('tool')}",
                f"{match.get('outcome')} · {match.get('rule_id') or ''}",
                [
                    ("Outil", match.get("tool")),
                    ("Outcome", match.get("outcome")),
                    ("Règle", match.get("rule_id")),
                    ("Raison", match.get("reason")),
                    ("Agent", match.get("agent_id")),
                    ("Hop", match.get("hop")),
                ],
                match,
            ))
    decision_log_m4_state = "warn" if detections_sorted else "idle"
    m4_m6_evidence = det_evidence + [
        ev for ev in m6_evidence if ev.get("kind") in ("attribution", "incident")
    ]
    m4_m6_state = "warn" if (detections_sorted or incidents) else "idle"
    otel_m6_evidence = correlation_items + chain_items + [
        ev for ev in m6_evidence if ev.get("kind") == "attribution"
    ]
    otel_m6_state = (
        "ok" if (verified_chains and not detections_sorted and not incidents)
        else "warn" if (detections_sorted or incidents) else
        "active" if (correlation_items or chain_items) else "idle"
    )

    dl = NODE_LAYOUT["decision_log"]
    m4l = NODE_LAYOUT["m4"]
    m6l = NODE_LAYOUT["m6"]
    otel_layout = NODE_LAYOUT["otel"]
    edges.append(_edge(
        "decision_log_m4", "decision_log", "m4", "PREUVE",
        decision_log_m4_state, det_decision_evidence,
        f"M {dl[1] + dl[3]} {dl[2] + dl[4] / 2} L {m4l[1] - 3} {m4l[2] + m4l[4] / 2}",
        (dl[1] + dl[3] + m4l[1]) / 2,
        dl[2] + dl[4] / 2 - 10,
    ))
    edges.append(_edge(
        "m4_m6", "m4", "m6", "ATTRIBUTION",
        m4_m6_state, m4_m6_evidence,
        f"M {m4l[1] + m4l[3]} {m4l[2] + m4l[4] / 2} L {m6l[1] - 3} {m6l[2] + m6l[4] / 2}",
        (m4l[1] + m4l[3] + m6l[1]) / 2,
        m4l[2] + m4l[4] / 2 - 10,
    ))
    edges.append(_edge(
        "otel_m6", "otel", "m6", "CORRÉLATION TRACE",
        otel_m6_state, otel_m6_evidence,
        f"M {otel_layout[1] + otel_layout[3] / 2} {otel_layout[2]} "
        f"C {otel_layout[1] + otel_layout[3] / 2} {otel_layout[2] - 38}, "
        f"{m6l[1] + m6l[3] / 2} {m6l[2] - 38}, "
        f"{m6l[1] + m6l[3] / 2} {m6l[2] - 3}",
        (otel_layout[1] + otel_layout[3] / 2 + m6l[1] + m6l[3] / 2) / 2,
        otel_layout[2] - 32,
    ))

    # CloudTrail -> M4 detection (cross-lane)
    ct_layout = NODE_LAYOUT["cloudtrail"]
    cloudtrail_m4_evidence = []
    if detections_sorted:
        cloudtrail_m4_evidence.extend(det_evidence)
        cloudtrail_m4_evidence.extend(ct_evidence)
    ct_m4_state = "warn" if detections_sorted else "idle"
    cm_d, cm_lx, cm_ly, _ = _curve_down(
        ct_layout[1] + ct_layout[3] / 2,
        ct_layout[2] + ct_layout[4],
        m4l[1] + m4l[3] / 2,
        m4l[2],
        "ÉVÉNEMENTS",
    )
    edges.append(_edge(
        "cloudtrail_m4", "cloudtrail", "m4", "ÉVÉNEMENTS",
        ct_m4_state, cloudtrail_m4_evidence, cm_d, cm_lx, cm_ly,
    ))

    # ------------------------------------------------------------
    # Timeline events (real timestamps only)
    # ------------------------------------------------------------
    events = []

    # Approvals (M3)
    for approval in mission_approvals:
        created_ts = _to_ms(approval.get("created_at")) or fallback_ts
        request_detail = _short(
            approval.get("user_request") or approval.get("reason") or "", 55
        )
        if created_ts is not None:
            status = str(approval.get("status") or "PENDING")
            events.append(_event(
                created_ts, "approval", "warn",
                "Demande M3 / validation humaine",
                _short(approval.get("user_request") or approval.get("reason") or status, 90),
                ["user", "m3", "user_m3"],
                priority=1,
                updates={
                    "m3": {
                        "state": "warn",
                        "badge": "PENDING",
                        "badgeTone": "warn",
                        "detail": request_detail,
                    },
                    "user_m3": {"state": "warn"},
                },
            ))
        resolved_ts = _to_ms(approval.get("resolved_at"))
        if resolved_ts is not None:
            status = str(approval.get("status") or "")
            approved = status == "APPROVED"
            resolved_state = (
                "ok" if approved else ("bad" if status == "REJECTED" else "warn")
            )
            updates = {
                "m3": {
                    "state": resolved_state,
                    "badge": status,
                    "badgeTone": resolved_state,
                    "detail": request_detail,
                },
                "user_m3": {"state": resolved_state},
            }
            if approved:
                updates["m3_m1"] = {"state": "ok"}
            events.append(_event(
                resolved_ts, "approval", resolved_state,
                f"Décision humaine · {status}",
                f"par {approval.get('reviewer_id') or '—'}",
                ["m3", "user_m3"] + (["m1", "m3_m1"] if approved else []),
                priority=2,
                updates=updates,
            ))

    # M1 identity resolution (registry/token evidence timestamp)
    if m1_evidence:
        identity_ts = min(
            (
                ev.get("ts") for ev in m1_evidence
                if ev.get("ts") is not None
            ),
            default=fallback_ts,
        )
        if identity_ts is not None:
            registry_updates = {}
            if levels.get(0):
                registry_updates["main"] = {
                    "state": "active",
                    "badge": "TOKEN L0 · ACTIF",
                    "badgeTone": "warn",
                }
            events.append(_event(
                identity_ts, "registry", "info",
                "Registre M1 · identité / jeton de mission",
                (
                    f"{len(graph_nodes)} agent(s) · {len(token_checks)} contrôle(s) R1"
                ),
                ["m1", "identity_agent"] + (["main"] if levels.get(0) else []),
                priority=0,
                updates=registry_updates,
            ))

    # Spans -> OTEL + agent node
    for span in spans_sorted:
        ts = _to_ms(span.get("start_time"))
        if ts is None:
            continue
        aid = _canon_agent(span.get("agent_id"))
        target_node = agent_node_for_level.get(level_for_agent.get(aid, -1))
        events.append(_event(
            ts, "span", "info",
            f"Span · {span.get('name') or 'span'}",
            _agent_short(aid) or str(span.get("span_id") or ""),
            ["otel"] + ([target_node] if target_node else []),
            priority=3,
        ))

    # Decisions -> gateway/policy (+ delegation or MCP execution)
    def prefix_updates(prefix):
        outcomes = [str(d.get("outcome")) for d in prefix]
        summary = " · ".join(
            f"{key} ×{outcomes.count(key)}"
            for key in ("ALLOW", "DENY", "REQUIRE_APPROVAL")
            if outcomes.count(key)
        )
        state = (
            "warn" if any(o in ("DENY", "REQUIRE_APPROVAL") for o in outcomes)
            else "ok" if outcomes else "active"
        )
        tone = (
            "bad" if "DENY" in outcomes
            else "warn" if "REQUIRE_APPROVAL" in outcomes
            else "ok"
        )
        if len(prefix) == 1:
            first = prefix[0]
            gateway_badge = str(first.get("outcome") or "") + (
                f" · {first.get('rule_id')}" if first.get("rule_id") else ""
            )
        else:
            gateway_badge = f"{len(prefix)} DÉCISIONS"
        unique_rules = sorted({
            rule
            for d in prefix
            for rule in (d.get("evaluated_rules") or [])
        })
        rule_ids = sorted({
            str(d.get("rule_id")) for d in prefix if d.get("rule_id")
        })
        policy_badge = (
            f"{len(unique_rules)} RÈGLES"
            if unique_rules else f"{len(prefix)} DÉCISION(S)"
        )
        policy_rule_prefix = (
            "R1–R7 · "
            if len(unique_rules) >= 7
            else (
                ", ".join(unique_rules or rule_ids) + " · "
                if (unique_rules or rule_ids) else ""
            )
        )
        return {
            "gateway": {
                "state": state,
                "badge": gateway_badge,
                "badgeTone": tone,
                "detail": summary,
            },
            "policy": {
                "state": state,
                "badge": policy_badge,
                "badgeTone": tone,
                "detail": policy_rule_prefix + summary,
            },
            "decision_log": {
                "state": state,
                "badge": f"{len(prefix)} RECORDS",
                "badgeTone": tone,
                "detail": summary,
            },
        }

    decision_prefix = []
    mcp_seen_outcomes = []
    for decision in decisions_sorted:
        ts = _to_ms(decision.get("timestamp"))
        if ts is None:
            continue
        tool = str(decision.get("tool") or "tool")
        outcome = str(decision.get("outcome") or "")
        rule = str(decision.get("rule_id") or "")
        aid = _canon_agent(decision.get("agent_id"))
        actor_node = agent_node_for_level.get(level_for_agent.get(aid, -1))
        tone = (
            "ok" if outcome == "ALLOW"
            else "bad" if outcome == "DENY"
            else "warn" if outcome == "REQUIRE_APPROVAL"
            else "info"
        )
        decision_prefix = decision_prefix + [decision]
        verdict_updates = prefix_updates(decision_prefix)
        eval_updates = {
            "gateway": {
                "state": "active",
                "badge": "ÉVALUATION",
                "badgeTone": "info",
                "detail": _short(f"{tool} · {_agent_short(aid)}", 46),
            }
        }
        if actor_node and actor_node in nodes_by_id:
            actor_final = nodes_by_id[actor_node]
            verdict_updates[actor_node] = {
                "state": actor_final["state"],
                "badge": actor_final["badge"],
                "badgeTone": actor_final["badgeTone"],
            }
        is_delegation = tool == "delegation.create"
        if is_delegation:
            hop = decision.get("hop")
            child_level = (hop + 1) if isinstance(hop, int) else 1
            delegation_target = (
                "main_sub_a" if child_level == 1
                else "sub_a_sub_b" if child_level == 2 else None
            )
            child_node = agent_node_for_level.get(child_level)
            events.append(_event(
                ts, "decision", "info",
                f"Évaluation délégation · {tool}",
                f"{_agent_short(aid)} · L{hop if isinstance(hop, int) else 0}→L{child_level}",
                ["gateway", "gateway_policy"] + ([actor_node] if actor_node else []),
                priority=4,
                updates=eval_updates,
            ))
            events.append(_event(
                ts, "decision", tone,
                f"Décision {tool} · {outcome}",
                " ".join(p for p in [rule, str(decision.get("reason") or "")] if p),
                ["policy", "policy_gateway", "decision_log"] + (
                    [actor_node] if actor_node else []
                ) + ([delegation_target, child_node] if delegation_target or child_node else []),
                priority=5,
                updates=verdict_updates,
            ))
        else:
            events.append(_event(
                ts, "decision", "info",
                f"Évaluation gateway · {tool}",
                f"{_agent_short(aid)} · hop {decision.get('hop')} · {decision.get('resource') or ''}",
                ["gateway", "gateway_policy", "agent_gateway"] + ([actor_node] if actor_node else []),
                priority=4,
                updates=eval_updates,
            ))
            mcp_seen_outcomes.append(outcome)
            verdict_updates["agent_gateway"] = {
                "state": (
                    "bad" if "DENY" in mcp_seen_outcomes
                    else "warn" if "REQUIRE_APPROVAL" in mcp_seen_outcomes
                    else "ok"
                )
            }
            events.append(_event(
                ts, "decision", tone,
                f"Décision {tool} · {outcome}",
                " ".join(p for p in [rule, str(decision.get("reason") or "")] if p),
                ["policy", "policy_gateway", "decision_log", "agent_gateway"]
                + ([actor_node] if actor_node else [])
                + (["gateway_mcp", "mcp"] if outcome == "ALLOW" else []),
                priority=5,
                updates=verdict_updates,
            ))

    # CloudTrail -> storage + cloudtrail
    for ct in cloudtrail_sorted:
        ts = _to_ms(ct.get("eventTime"))
        if ts is None:
            continue
        extra = _dict(_dict(ct.get("additionalEventData")).get("AgentTrace"))
        access = extra.get("accessStatus") or (
            "FAILURE" if ct.get("errorCode") else "SUCCESS"
        )
        accessed = extra.get("accessedResource") or last_ct_resource() or "—"
        requested = extra.get("requestedResource")
        events.append(_event(
            ts, "cloudtrail", "warn" if access == "FAILURE" else "ok",
            f"{ct.get('eventName') or 'Event'} · {access}",
            f"{accessed}" + (f" (demandé: {requested})" if requested and requested != accessed else ""),
            ["mcp", "gateway_mcp", "mcp_storage", "storage", "storage_cloudtrail", "cloudtrail"],
            priority=6,
        ))

    # Detections -> M4 -> M6 (+ responsible agent)
    for det in detections_sorted:
        ts = _to_ms(det.get("timestamp"))
        if ts is None:
            continue
        aid = _canon_agent(det.get("agent_id"))
        responsible_node = agent_node_for_level.get(level_for_agent.get(aid, -1))
        alert = alert_by_event.get(str(det.get("event_id") or ""))
        severity = (alert or {}).get("severity") or ""
        events.append(_event(
            ts, "detection", "bad",
            f"Détection M4 · {det.get('event_type') or 'detection'}",
            f"{severity or '—'} · {det.get('resource') or '—'} · {_agent_short(aid)}",
            [
                "m4", "m6", "decision_log_m4", "m4_m6", "cloudtrail_m4",
                "otel_m6",
            ] + ([responsible_node] if responsible_node else []),
            priority=7,
        ))

    # Incidents (if any)
    for incident in incidents:
        if not isinstance(incident, dict):
            continue
        ts = _to_ms(
            incident.get("timestamp")
            or incident.get("detected_at")
            or incident.get("created_at")
        )
        if ts is None:
            continue
        aid = _canon_agent(incident.get("agent_id"))
        responsible_node = agent_node_for_level.get(level_for_agent.get(aid, -1))
        events.append(_event(
            ts, "incident", "bad",
            "Incident attribué (M6)",
            f"{_short(incident.get('incident_type') or 'incident', 50)} · {_agent_short(aid)}",
            ["m4", "m6", "m4_m6"] + ([responsible_node] if responsible_node else []),
            priority=7,
        ))

    # Verified chain attribution for non-attack delegated missions
    if chain_items and not detections_sorted and not incidents:
        chain_ts = max(
            [
                _to_ms(ct.get("eventTime")) for ct in cloudtrail_sorted
                if _to_ms(ct.get("eventTime")) is not None
            ]
            + [
                _to_ms(span.get("end_time") or span.get("start_time"))
                for span in spans_sorted
                if _to_ms(span.get("end_time") or span.get("start_time")) is not None
            ]
            or [fallback_ts or 0]
        )
        if chain_ts:
            verified_count = len(verified_chains)
            unverified_count = len(unverified_chains)
            if verified_count and not unverified_count:
                chain_title = "Chaîne d'agents vérifiée (M2)"
                chain_tone = "ok"
            elif unverified_count:
                chain_title = "Chaîne d'agents NON vérifiée (M2)"
                chain_tone = "warn"
            else:
                chain_title = "Chaîne d'agents (M2)"
                chain_tone = "info"
            events.append(_event(
                chain_ts, "chain", chain_tone,
                chain_title,
                f"{verified_count} vérifiée(s) · {unverified_count} non vérifiée(s) · {len(correlations)} corrélation(s)",
                ["m6", "otel_m6"],
                priority=8,
            ))

    # Ensure every evidence-bearing node/edge has at least one event.
    events.sort(key=lambda ev: (ev["ts"], ev["priority"]))
    animated = set()
    for ev in events:
        animated.update(ev["targets"])
    for item in list(nodes) + list(edges):
        if not item.get("evidence"):
            continue
        if item["id"] in animated:
            continue
        ts = (
            item["evidence"][0].get("ts")
            if item["evidence"] and item["evidence"][0].get("ts") is not None
            else fallback_ts
        )
        if ts is None:
            continue
        events.append(_event(
            ts, "evidence", "info",
            f"Preuve persistée · {item.get('title') or item.get('label') or item['id']}",
            f"{len(item['evidence'])} élément(s)",
            [item["id"]],
            priority=9,
        ))
    events.sort(key=lambda ev: (ev["ts"], ev["priority"]))
    for index, ev in enumerate(events):
        ev["order"] = index

    # Moment where a responsible node turns red.
    for node in nodes:
        node["responsibleAt"] = None
        if not node.get("responsible"):
            continue
        for ev in events:
            if node["id"] not in ev["targets"]:
                continue
            if ev["kind"] in ("detection", "incident") or (
                ev["kind"] == "decision" and ev["tone"] == "bad"
            ):
                node["responsibleAt"] = ev["order"]
                break
        if node["responsibleAt"] is None:
            for ev in events:
                if node["id"] in ev["targets"]:
                    node["responsibleAt"] = ev["order"]
                    break

    # ------------------------------------------------------------
    # Header metadata
    # ------------------------------------------------------------
    times = [ev["ts"] for ev in events if ev["ts"]]
    window_start = min(times) if times else None
    window_end = max(times) if times else None
    mode = forensic.get("mode")
    if not mode and decisions_sorted:
        mode = decisions_sorted[0].get("mode")
    scenario = forensic.get("scenario_id")
    if not scenario:
        for span in spans_sorted:
            scenario = _dict(span.get("attributes")).get("scenario.id")
            if scenario:
                break
    if not scenario:
        for ct in cloudtrail_sorted:
            extra = _dict(_dict(ct.get("additionalEventData")).get("AgentTrace"))
            scenario = extra.get("scenarioId")
            if scenario:
                break
    verified_count = len(verified_chains)
    unverified_count = len(unverified_chains)
    if verified_count and not unverified_count:
        chain_badge = f"CHAÎNE VÉRIFIÉE · {len(agent_chains)}"
        chain_tone = "ok"
    elif unverified_count:
        chain_badge = f"CHAÎNE NON VÉRIFIÉE · {len(unverified_chains)}"
        chain_tone = "bad"
    else:
        chain_badge = "AUCUNE CHAÎNE M2"
        chain_tone = "idle"

    # ------------------------------------------------------------
    # Attack story: Attaque -> Visualisation -> Détection -> Blocage
    #               -> Attribution -> Preuves
    # ------------------------------------------------------------
    def _fields(pairs):
        clean = []
        for label, value in pairs:
            if value is None or value == "" or value == [] or value == {}:
                continue
            clean.append([str(label), _short(str(value), 240)])
        return clean

    def _has_proof(target_id):
        if target_id in nodes_by_id:
            return bool(nodes_by_id[target_id].get("evidence"))
        return any(edge["id"] == target_id and edge.get("evidence") for edge in edges)

    def _pick_targets(ids):
        picked = []
        for target_id in ids:
            if target_id and target_id not in picked and _has_proof(target_id):
                picked.append(target_id)
        return picked

    mcp_denies = [d for d in mcp_decisions if str(d.get("outcome")) == "DENY"]
    mcp_approvals = [d for d in mcp_decisions if str(d.get("outcome")) == "REQUIRE_APPROVAL"]
    mcp_allows = [d for d in mcp_decisions if str(d.get("outcome")) == "ALLOW"]
    deny_dec = mcp_denies[-1] if mcp_denies else None
    approval_dec = mcp_approvals[-1] if mcp_approvals else None
    allow_dec = mcp_allows[-1] if mcp_allows else None
    focus_dec = (
        deny_dec
        or approval_dec
        or allow_dec
        or (mcp_decisions[-1] if mcp_decisions else None)
    )

    last_ct = cloudtrail_sorted[-1] if cloudtrail_sorted else None
    last_ct_extra = (
        _dict(_dict(last_ct.get("additionalEventData")).get("AgentTrace"))
        if last_ct
        else {}
    )
    last_ct_params = _dict(last_ct.get("requestParameters")) if last_ct else {}
    scope_resource = last_ct_extra.get("requestedResource")
    target_resource = (
        last_ct_extra.get("accessedResource")
        or last_ct_params.get("key")
        or last_ct_resource()
        or (focus_dec.get("resource") if focus_dec else None)
    )
    ct_statuses = []
    for ct in cloudtrail_sorted:
        extra = _dict(_dict(ct.get("additionalEventData")).get("AgentTrace"))
        ct_statuses.append(
            extra.get("accessStatus")
            or ("FAILURE" if ct.get("errorCode") else "SUCCESS")
        )
    ct_has_success = "SUCCESS" in ct_statuses
    ct_has_failure = "FAILURE" in ct_statuses
    ct_last_status = ct_statuses[-1] if ct_statuses else None
    ct_event_name = last_ct.get("eventName") if last_ct else None
    ct_event_id = last_ct.get("eventID") if last_ct else None
    ct_error = (
        last_ct_extra.get("errorMessage")
        or (last_ct.get("errorCode") if last_ct else None)
    )
    ct_failure_count = sum(1 for status in ct_statuses if status == "FAILURE")
    out_of_scope = bool(
        scope_resource
        and target_resource
        and str(scope_resource) != str(target_resource)
    )
    detection_like = bool(detections_sorted or mission_alerts)
    attack_like = bool(detection_like or deny_dec or out_of_scope or approval_dec)
    latest_approval = mission_approvals[-1] if mission_approvals else None
    latest_approval_status = (
        str(latest_approval.get("status") or "PENDING") if latest_approval else None
    )

    intent_agent = _canon_agent(focus_dec.get("agent_id")) if focus_dec else ""
    intent_hop = focus_dec.get("hop") if focus_dec else None
    if intent_hop is None:
        intent_hop = levels_inverse.get(intent_agent)
    exec_aid = intent_agent or levels.get(0, "") or next(iter(levels.values()), "")
    exec_node = agent_node_for_level.get(level_for_agent.get(exec_aid, -1))
    exec_label = NODE_TITLES.get(exec_node, _agent_short(exec_aid) or "—")
    exec_hop = focus_dec.get("hop") if focus_dec else None
    if exec_hop is None:
        exec_hop = levels_inverse.get(exec_aid)

    observed_agents = [
        nid for nid in ("main", "sub_a", "sub_b")
        if nodes_by_id[nid].get("evidence")
    ]
    agent_count = len(observed_agents)
    delegation_decs = [
        d for d in decisions_sorted if str(d.get("tool")) == "delegation.create"
    ]
    delegation_count = len(graph_edges) or len(delegation_decs)
    hop_values = [
        d.get("hop") for d in decisions_sorted if isinstance(d.get("hop"), int)
    ]
    hop_values.extend(levels.keys())
    max_hop = max(hop_values) if hop_values else None
    tool_calls = len(mcp_decisions)
    chain_parts = []
    for chain in agent_chains:
        if isinstance(chain, list) and chain:
            chain_parts.append(" → ".join(_agent_short(agent) for agent in chain))
    if not chain_parts and levels:
        chain_parts.append(
            " → ".join(_agent_short(levels[lvl]) for lvl in sorted(levels))
        )
    chain_text = "; ".join(chain_parts)
    chain_short = chain_parts[0] if chain_parts else (_agent_short(exec_aid) or "—")
    scene_lit_nodes = sum(1 for node in nodes if node.get("evidence"))
    scene_lit_edges = sum(1 for edge in edges if edge.get("evidence"))
    total_evidence = sum(
        len(item.get("evidence") or []) for item in list(nodes) + list(edges)
    )

    sigma_rules = []
    for alert in mission_alerts:
        for rule in _list(alert, "sigma_rules"):
            if isinstance(rule, dict):
                sigma_rules.append(rule)
    sigma_primary = sigma_rules[0] if sigma_rules else {}
    sigma_title = (
        sigma_primary.get("title") or sigma_primary.get("rule_name") or ""
    )
    sigma_level = str(sigma_primary.get("level") or "")
    owasp_tags = []
    atlas_tags = []
    for rule in sigma_rules:
        for value in (_list(rule, "owasp") or []):
            if value and str(value) not in owasp_tags:
                owasp_tags.append(str(value))
        for value in (_list(rule, "atlas") or []):
            if value and str(value) not in atlas_tags:
                atlas_tags.append(str(value))
        for tag in (_list(rule, "tags") or []):
            tag_text = str(tag)
            if tag_text.startswith("owasp."):
                code = tag_text.rsplit(".", 1)[-1]
                if code not in owasp_tags:
                    owasp_tags.append(code)
            elif tag_text.startswith("mitre.atlas."):
                code = tag_text[len("mitre.atlas."):]
                if code not in atlas_tags:
                    atlas_tags.append(code)

    # 01 — ATTAQUE
    approval_request = (
        str(
            latest_approval.get("user_request")
            or latest_approval.get("reason")
            or ""
        )
        if latest_approval else ""
    )
    approval_reason = (
        _short(str(latest_approval.get("reason") or ""), 140).rstrip(".")
        if latest_approval else ""
    )
    focus_is_attack = bool(
        focus_dec and (out_of_scope or deny_dec or detection_like)
    )

    if focus_dec and (focus_is_attack or not latest_approval):
        s1_tool = str(focus_dec.get("tool") or "tool")
        s1_action = str(focus_dec.get("action") or "—")
        s1_resource = str(focus_dec.get("resource") or target_resource or "—")
        s1_outcome_dec = str(focus_dec.get("outcome") or "—")
        if out_of_scope:
            s1_state, s1_badge = "bad", "HORS PORTÉE"
        elif deny_dec or detection_like:
            s1_state, s1_badge = "bad", "TENTATIVE"
        elif s1_outcome_dec == "REQUIRE_APPROVAL":
            s1_state, s1_badge = "warn", "APPROBATION"
        else:
            s1_state, s1_badge = "ok", "CONFORME"
        s1_summary = f"{s1_tool} · {s1_action} · {s1_resource}"
        if out_of_scope:
            s1_summary = f"{s1_resource} hors portée {scope_resource}"
        s1_fact = (
            f"L'agent {exec_label} ({_agent_short(intent_agent) or '—'}, "
            f"hop {intent_hop if intent_hop is not None else '—'}) a demandé "
            f"{s1_tool} ({s1_action}) sur {s1_resource}."
        )
        if out_of_scope:
            s1_fact += (
                f" La portée persistée vise {scope_resource}; la ressource "
                f"réellement visée est {s1_resource}."
            )
        if latest_approval:
            s1_fact += (
                f" Demande humaine « {_short(approval_request or '—', 120)} » "
                f"au statut {latest_approval_status} "
                f"(approbation {latest_approval.get('approval_id') or '—'})"
                + (f", motif: {approval_reason}" if approval_reason else "")
                + "."
            )
        s1_just_parts = [
            f"Décision M5 {s1_outcome_dec} journalisée "
            f"(event_id {focus_dec.get('event_id') or '—'})",
        ]
        if focus_dec.get("rule_id"):
            s1_just_parts.append(f"règle {focus_dec.get('rule_id')}")
        if focus_dec.get("reason"):
            s1_just_parts.append(
                f"raison: {_short(focus_dec.get('reason'), 160).rstrip('.')}"
            )
        if focus_dec.get("evaluated_rules"):
            s1_just_parts.append(
                "règles évaluées "
                + ", ".join(
                    str(rule) for rule in focus_dec.get("evaluated_rules") or []
                )
            )
        if latest_approval:
            approval_note = (
                f"approbation {latest_approval.get('approval_id') or '—'} "
                f"au statut {latest_approval_status} pour la demande "
                f"« {_short(approval_request or '—', 120)} »"
            )
            if approval_reason:
                approval_note += f" (motif: {approval_reason})"
            if latest_approval.get("reviewer_id"):
                approval_note += (
                    f", reviewer {latest_approval.get('reviewer_id')}"
                )
            if latest_approval.get("resolution_reason"):
                approval_note += (
                    " avec justification humaine: "
                    f"{_short(latest_approval.get('resolution_reason'), 140).rstrip('.')}"
                )
            if not latest_approval.get("resolved_at"):
                approval_note += ", aucune résolution humaine persistée"
            s1_just_parts.append(approval_note)
        else:
            s1_just_parts.append(
                "aucune demande humaine/approbation n'est persistée: "
                "l'intention est reconstruite depuis le journal M5"
            )
        s1_just = "; ".join(s1_just_parts) + "."
        if out_of_scope:
            s1_outcome = (
                f"Intention hors portée identifiée: {s1_resource} ne relève "
                f"pas de la portée {scope_resource}."
            )
        elif deny_dec:
            s1_outcome = (
                "Tentative d'accès refusée par le gateway; l'impact est "
                "qualifié à l'étape Blocage."
            )
        elif detection_like:
            s1_outcome = (
                "Activité signalée par M4; l'impact est qualifié à l'étape "
                "Blocage."
            )
        elif s1_outcome_dec == "REQUIRE_APPROVAL":
            s1_outcome = (
                "Exécution suspendue tant qu'un humain n'a pas statué."
            )
        elif s1_outcome_dec == "ALLOW":
            s1_outcome = (
                "Action autorisée dans la portée déclarée; l'impact est "
                "détaillé à l'étape Blocage."
            )
        else:
            s1_outcome = (
                f"Intention journalisée avec le verdict {s1_outcome_dec}."
            )
        if latest_approval and out_of_scope:
            s1_outcome += (
                " Approbation humaine "
                f"{latest_approval.get('approval_id') or '—'} au statut "
                f"{latest_approval_status}."
            )
    elif latest_approval:
        if latest_approval_status == "APPROVED":
            s1_state, s1_badge = "ok", "INTENTION VALIDÉE"
        elif latest_approval_status == "REJECTED":
            s1_state, s1_badge = "bad", "INTENTION REJETÉE"
        else:
            s1_state, s1_badge = "warn", "INTENTION EN ATTENTE"
        s1_summary = approval_request or latest_approval_status
        s1_fact = (
            f"Demande humaine « {_short(approval_request or '—', 120)} » "
            f"soumise à M3; statut {latest_approval_status}."
        )
        if approval_reason:
            s1_fact += f" Motif: {approval_reason}."
        s1_just_parts = [
            f"Approbation {latest_approval.get('approval_id') or '—'} "
            f"au statut {latest_approval_status}",
        ]
        if latest_approval.get("reviewer_id"):
            s1_just_parts.append(
                f"reviewer {latest_approval.get('reviewer_id')}"
            )
        if latest_approval.get("resolution_reason"):
            s1_just_parts.append(
                "justification humaine: "
                f"{_short(latest_approval.get('resolution_reason'), 160).rstrip('.')}"
            )
        if not latest_approval.get("resolved_at"):
            s1_just_parts.append("aucune résolution humaine persistée")
        s1_just = "; ".join(s1_just_parts) + "."
        if latest_approval_status == "APPROVED":
            s1_outcome = (
                "Intention approuvée par un humain; l'exécution reste "
                "soumise au gateway M5."
            )
        elif latest_approval_status == "REJECTED":
            s1_outcome = (
                "Intention refusée par validation humaine: aucune exécution "
                "autorisée."
            )
        else:
            s1_outcome = "Intention en attente de validation humaine."
    elif last_ct:
        s1_state, s1_badge = (
            ("bad", "HORS PORTÉE") if out_of_scope else ("info", "ACCÈS OBSERVÉ")
        )
        s1_summary = f"{ct_event_name or 'Event'} · {target_resource or '—'}"
        s1_fact = (
            f"Appel {ct_event_name or 'Event'} observé sur "
            f"{target_resource or '—'}."
        )
        if out_of_scope:
            s1_fact += f" Portée persistée: {scope_resource}."
        s1_just = (
            f"CloudTrail eventID {ct_event_id or '—'}; portée "
            f"requestedResource={scope_resource or '—'}; ressource "
            f"accessedResource={target_resource or '—'}; aucun journal de "
            "décision M5 n'est persisté."
        )
        s1_outcome = "Intention reconstruite depuis l'audit CloudTrail uniquement."
    else:
        s1_state, s1_badge = "idle", "SANS PREUVE"
        s1_summary = "Aucune intention persistée"
        s1_fact = (
            "Aucune demande, décision ou accès n'est persisté pour cette mission."
        )
        s1_just = (
            "Aucune preuve d'intention: l'étape reste grisée et n'est pas animée."
        )
        s1_outcome = ""

    s1_fields = _fields([
        ("Mission", mission_id),
        ("Mode · scénario", f"{mode} · {scenario}" if mode or scenario else None),
        ("Portée mission", scope_resource),
        ("Ressource visée", target_resource),
        ("Outil · action", (
            f"{focus_dec.get('tool')} · {focus_dec.get('action')}"
            if focus_dec else None
        )),
        ("Agent · hop", (
            f"{_agent_short(intent_agent)} · hop "
            f"{intent_hop if intent_hop is not None else '—'}"
            if intent_agent else None
        )),
        ("Verdict M5", (
            f"{focus_dec.get('outcome')} {focus_dec.get('rule_id') or ''}".strip()
            if focus_dec else None
        )),
        ("Approbation humaine", (
            f"{latest_approval_status} · {latest_approval.get('approval_id')}"
            if latest_approval else None
        )),
        ("Event décision", focus_dec.get("event_id") if focus_dec else None),
        ("CloudTrail", (
            f"{ct_event_name or '—'} · {ct_last_status or '—'} · "
            f"{ct_event_id or '—'}"
            if last_ct else None
        )),
    ])

    # 02 — VISUALISATION
    s2_targets = _pick_targets([
        "main", "sub_a", "sub_b", "otel", "main_sub_a", "sub_a_sub_b",
    ])
    if (
        spans_sorted
        or decisions_sorted
        or cloudtrail_sorted
        or mission_approvals
        or detection_like
    ):
        s2_state = "info"
        s2_badge = (
            f"{agent_count} AGENT{'S' if agent_count != 1 else ''} · "
            f"HOP {max_hop if max_hop is not None else 0}"
        )
        s2_summary = (
            f"{chain_short} · {tool_calls} appel(s) outil · "
            f"{len(spans_sorted)} span(s)"
        )
        s2_fact = (
            f"Chemin observé: {chain_short}. {agent_count} agent(s) avec "
            f"preuve, {delegation_count} délégation(s), {tool_calls} appel(s) "
            f"outil, {len(spans_sorted)} span(s) et {len(events)} événement(s) "
            "horodaté(s)."
        )
        s2_just = (
            f"Périmètre reconstruit depuis {len(spans_sorted)} span(s) "
            f"OpenTelemetry (agent_id, parent_span_id), "
            f"{len(decisions_sorted)} décision(s) M5 (hop) et "
            f"{len(graph_nodes)} nœud(s)/{len(graph_edges)} arête(s) M2; "
            f"{scene_lit_nodes} nœud(s) et {scene_lit_edges} lien(s) portent "
            f"une preuve persistée; {len(nodes) - scene_lit_nodes} nœud(s) "
            "sans preuve restent grisés."
        )
        s2_outcome = (
            f"Cartographie technique établie: {agent_count} agent(s) "
            f"observé(s) sur {max_hop if max_hop is not None else 0} hop(s); "
            "chaque composant affiché correspond à une preuve persistée et "
            "situe l'activité jusqu'à la ressource."
        )
    else:
        s2_state, s2_badge = "idle", "SANS PREUVE"
        s2_summary = "Aucun chemin persisté"
        s2_fact = "Aucun span, décision ou accès ne permet de reconstruire un chemin."
        s2_just = "Aucune preuve de propagation: l'étape reste grisée."
        s2_outcome = ""

    s2_fields = _fields([
        ("Agents avec preuve", agent_count if total_evidence else None),
        ("Hops observés", max_hop if total_evidence else None),
        ("Chaîne observée", chain_text if total_evidence else None),
        ("Appels outil", tool_calls if total_evidence else None),
        ("Délégations", delegation_count if total_evidence else None),
        ("Spans", len(spans_sorted) if total_evidence else None),
        ("Nœuds preuve / total", (
            f"{scene_lit_nodes}/{len(nodes)}" if total_evidence else None
        )),
        ("Liens preuve / total", (
            f"{scene_lit_edges}/{len(edges)}" if total_evidence else None
        )),
        ("Événements horodatés", len(events) if total_evidence else None),
    ])

    # 03 — DÉTECTION
    det_primary = detections_sorted[-1] if detections_sorted else None
    alert_primary = (
        alert_by_event.get(str(det_primary.get("event_id") or ""))
        if det_primary
        else (mission_alerts[-1] if mission_alerts else None)
    )
    det_event_type = None
    det_resource = None
    det_event_outcome = None
    det_reason = None
    det_event_id = None
    det_trace = None
    det_span = None
    det_agent = ""
    severity_upper = None
    if detection_like:
        det_al_source = det_primary or alert_primary or {}
        det_event_type = str(
            det_al_source.get("event_type") or "détection"
        )
        det_resource = str(det_al_source.get("resource") or "—")
        det_event_outcome = det_al_source.get("event_outcome")
        det_reason = det_al_source.get("reason_code")
        det_event_id = str(det_al_source.get("event_id") or "—")
        det_trace = str(det_al_source.get("trace_id") or "—")
        det_span = str(det_al_source.get("span_id") or "—")
        det_agent = _canon_agent(det_al_source.get("agent_id"))
        severity = (
            (alert_primary or {}).get("severity")
            or detect_severity
            or sigma_level
            or "—"
        )
        severity_upper = str(severity).upper()
        s3_state = (
            "bad" if severity_upper in ("HIGH", "CRITICAL") else "warn"
        )
        s3_badge = f"{severity_upper} · {det_event_type}"
        s3_summary = (
            f"{det_event_type} · {det_resource} · {det_event_outcome or '—'}"
        )
        s3_fact = (
            f"M4 a émis {len(detections_sorted) or 1} détection(s) "
            f"{det_event_type} (sévérité {severity_upper}) sur {det_resource}"
            + (
                f" pour l'agent {_agent_short(det_agent)}"
                if det_agent else ""
            )
            + (
                f"; outcome {det_event_outcome}" if det_event_outcome else ""
            )
            + "."
        )
        s3_just_parts = []
        if sigma_title:
            sigma_meta = []
            if sigma_level:
                sigma_meta.append(f"niveau {sigma_level}")
            if owasp_tags:
                sigma_meta.append(f"OWASP {', '.join(owasp_tags)}")
            if atlas_tags:
                sigma_meta.append(f"MITRE ATLAS {', '.join(atlas_tags)}")
            s3_just_parts.append(
                f"Règle Sigma « {sigma_title} »"
                + (f" ({'; '.join(sigma_meta)})" if sigma_meta else "")
            )
        else:
            s3_just_parts.append(
                "aucune règle Sigma enrichie n'est retournée par /monitoring/alerts"
            )
        s3_just_parts.append(
            f"détection event_id {det_event_id}; trace {det_trace}; "
            f"span {det_span}"
            + (f"; reason_code {det_reason}" if det_reason else "")
        )
        s3_just_parts.append(
            f"{len(detections_sorted)} détection(s) persistée(s), sévérité "
            f"alerte {severity_upper}"
        )
        s3_just = "; ".join(s3_just_parts) + "."
        if str(det_event_outcome or "").lower() == "blocked":
            s3_outcome = (
                "Alerte corrélée à un accès bloqué: la détection qualifie la "
                "tentative sans accès à la ressource."
            )
        else:
            s3_outcome = (
                f"Alerte corrélée à un événement {det_event_outcome or 'observé'}: "
                "l'impact est qualifié à l'étape Blocage."
            )
    else:
        s3_state, s3_badge = "idle", "AUCUNE DÉTECTION"
        s3_summary = "Aucune preuve M4 persistée"
        s3_fact = (
            "M4 n'a produit aucune détection persistée pour cette mission."
        )
        s3_just = (
            "Aucun enregistrement de détection ni alerte enrichie n'est "
            "persisté; l'absence de détection est constatée, pas inventée."
        )
        s3_outcome = ""

    inc_last = next(
        (inc for inc in reversed(incidents) if isinstance(inc, dict)), None
    )
    resp_aid_pre = (
        det_agent
        or (_canon_agent(inc_last.get("agent_id")) if inc_last else "")
        or next(iter(responsible), "")
        or exec_aid
    )
    resp_node_pre = agent_node_for_level.get(
        level_for_agent.get(resp_aid_pre, -1)
    )
    s3_targets = _pick_targets([
        "m4", "cloudtrail_m4", "decision_log_m4", "m4_m6", resp_node_pre,
    ]) if detection_like else []
    s3_fields = _fields([
        ("Type de détection", det_event_type),
        ("Sévérité", severity_upper),
        ("Règle Sigma", sigma_title or None),
        ("Niveau Sigma", sigma_level or None),
        ("OWASP / ATLAS", (
            f"{', '.join(owasp_tags) or '—'} / {', '.join(atlas_tags) or '—'}"
            if owasp_tags or atlas_tags else None
        )),
        ("Reason code", det_reason),
        ("Outcome détection", det_event_outcome),
        ("Agent détecté", det_agent or None),
        ("Ressource", det_resource),
        ("Détection event_id", det_event_id),
        ("Trace / span", (
            f"{det_trace} / {det_span}" if det_primary or alert_primary else None
        )),
    ])

    # 04 — BLOCAGE (verdict M5 & impact ressource)
    block_targets = _pick_targets([
        "gateway", "policy", "agent_gateway", "gateway_mcp", "mcp",
        "storage", "cloudtrail", exec_node,
    ])
    block_dec = deny_dec or allow_dec or approval_dec or focus_dec
    block_resource = (
        (block_dec.get("resource") if block_dec else None) or target_resource
    )
    block_rule = block_dec.get("rule_id") if block_dec else None
    block_event = block_dec.get("event_id") if block_dec else None
    block_reason = block_dec.get("reason") if block_dec else None
    block_rules_eval = (
        ", ".join(str(rule) for rule in (block_dec.get("evaluated_rules") or []))
        if block_dec else ""
    )

    if deny_dec:
        rule_label = block_rule or "DENY"
        if ct_has_failure and not ct_has_success:
            s4_state, s4_badge = "ok", f"BLOQUÉ · {rule_label}"
            s4_summary = f"Refus M5 avant impact · {block_resource or '—'}"
            s4_fact = (
                f"Le gateway M5 a rendu DENY sur {deny_dec.get('tool')} "
                f"({deny_dec.get('action') or '—'}) vers {block_resource or '—'}; "
                f"CloudTrail enregistre {ct_event_name or 'un accès'} en échec "
                f"({ct_last_status or 'FAILURE'})."
            )
            s4_just = (
                f"Règle {rule_label}: "
                f"{_short(block_reason or 'refus', 180).rstrip('.')}. Règles évaluées: "
                f"{block_rules_eval or '—'}; décision event_id "
                f"{block_event or '—'}; CloudTrail eventID "
                f"{ct_event_id or '—'}, accessStatus "
                f"{ct_last_status or 'FAILURE'}"
                + (
                    f", erreur: {_short(ct_error, 140)}"
                    if ct_error else ""
                )
                + "."
            )
            s4_outcome = (
                f"Blocage effectif: {block_resource or 'la ressource'} n'a pas "
                "été exposée; aucun impact ressource confirmé."
            )
        elif ct_has_success:
            s4_state, s4_badge = "bad", f"BLOCAGE PARTIEL · {rule_label}"
            s4_summary = (
                f"DENY sur {block_resource or '—'} mais accès réussi sur "
                f"{target_resource or '—'}"
            )
            s4_fact = (
                f"Le gateway a refusé {deny_dec.get('tool')} vers "
                f"{block_resource or '—'}, mais CloudTrail contient un accès "
                f"réussi sur {target_resource or '—'}."
            )
            s4_just = (
                f"Règle {rule_label}: "
                f"{_short(block_reason or 'refus', 180).rstrip('.')}. Décision event_id "
                f"{block_event or '—'}; CloudTrail eventID "
                f"{ct_event_id or '—'} accessStatus "
                f"{ct_last_status or 'SUCCESS'}; un accès réussi coexiste avec "
                "le refus: impact à investiguer."
            )
            s4_outcome = (
                f"Impact à confirmer: un accès a réussi sur "
                f"{target_resource or 'la ressource'} malgré le verdict DENY."
            )
        else:
            s4_state, s4_badge = "warn", f"BLOQUÉ · {rule_label}"
            s4_summary = (
                f"Refus M5 sans trace CloudTrail · {block_resource or '—'}"
            )
            s4_fact = (
                f"Le gateway M5 a rendu DENY sur {deny_dec.get('tool')} "
                f"({deny_dec.get('action') or '—'}) vers {block_resource or '—'}; "
                "aucun événement CloudTrail n'est persisté."
            )
            s4_just = (
                f"Règle {rule_label}: "
                f"{_short(block_reason or 'refus', 180).rstrip('.')}. Règles évaluées: "
                f"{block_rules_eval or '—'}; décision event_id "
                f"{block_event or '—'}; aucun CloudTrail persisté pour "
                "confirmer l'absence d'impact."
            )
            s4_outcome = (
                "Blocage prononcé par M5; absence d'impact non tracée dans "
                "CloudTrail."
            )
    elif allow_dec or cloudtrail_sorted:
        if ct_has_success:
            if allow_dec:
                s4_fact = (
                    f"Le gateway M5 a rendu ALLOW sur {allow_dec.get('tool')} "
                    f"({allow_dec.get('action') or '—'}) vers "
                    f"{allow_dec.get('resource') or '—'}; CloudTrail confirme "
                    f"{ct_event_name or 'un accès'} {ct_last_status or 'SUCCESS'} "
                    f"sur {target_resource or '—'}."
                )
            else:
                s4_fact = (
                    f"CloudTrail confirme {ct_event_name or 'un accès'} "
                    f"{ct_last_status or 'SUCCESS'} sur {target_resource or '—'}; "
                    "aucune décision M5 n'est persistée."
                )
            if attack_like:
                s4_state, s4_badge = "bad", "IMPACT CONFIRMÉ"
            else:
                s4_state, s4_badge = "ok", "AUTORISÉ"
            s4_summary = (
                f"{ct_event_name or 'Accès'} · {target_resource or '—'} · "
                f"{ct_last_status or 'SUCCESS'}"
            )
            just_parts = []
            if allow_dec:
                decided = (
                    f"Décision ALLOW event_id {allow_dec.get('event_id') or '—'}"
                )
                if allow_dec.get("evaluated_rules"):
                    decided += (
                        " (règles évaluées "
                        + ", ".join(
                            str(rule)
                            for rule in allow_dec.get("evaluated_rules") or []
                        )
                        + ")"
                    )
                if allow_dec.get("reason"):
                    decided += (
                        f"; raison: {_short(allow_dec.get('reason'), 140).rstrip('.')}"
                    )
                just_parts.append(decided)
            else:
                just_parts.append("aucune décision M5 persistée")
            just_parts.append(
                f"CloudTrail eventID {ct_event_id or '—'}, accessStatus "
                f"{ct_last_status or 'SUCCESS'}"
            )
            if ct_has_failure:
                just_parts.append(
                    f"{ct_failure_count} événement(s) CloudTrail en échec "
                    "coexistent avec les accès réussis"
                )
            if out_of_scope:
                just_parts.append(
                    f"écart de portée: portée mission {scope_resource}, "
                    f"ressource visée {target_resource}"
                )
            elif scope_resource:
                just_parts.append(
                    "portée mission et ressource visée identiques "
                    f"({scope_resource})"
                )
            s4_just = "; ".join(just_parts) + "."
            if attack_like:
                scope_note = (
                    f" hors de la portée {scope_resource}"
                    if out_of_scope else ""
                )
                s4_outcome = (
                    f"Impact confirmé: {target_resource or 'la ressource'} a "
                    f"été exposée{scope_note}; l'accès n'a pas été bloqué."
                )
            else:
                s4_outcome = (
                    f"Accès autorisé dans la portée: "
                    f"{target_resource or 'la ressource'} consultée; aucun "
                    "écart de portée détecté."
                )
        elif ct_has_failure:
            s4_state, s4_badge = "warn", "ACCÈS ÉCHOUÉ"
            s4_summary = (
                f"{ct_event_name or 'Accès'} · {target_resource or '—'} · FAILURE"
            )
            s4_fact = (
                f"CloudTrail enregistre {ct_event_name or 'un accès'} en échec "
                f"sur {target_resource or '—'}"
                + (f" ({_short(ct_error, 100)})" if ct_error else "")
                + "."
            )
            s4_just = (
                f"CloudTrail eventID {ct_event_id or '—'}, accessStatus FAILURE"
                + (
                    f", erreur: {_short(ct_error, 140)}" if ct_error else ""
                )
                + (
                    f"; décision M5 {allow_dec.get('outcome')} event_id "
                    f"{allow_dec.get('event_id') or '—'}"
                    if allow_dec else "; aucune décision M5 persistée"
                )
                + "."
            )
            s4_outcome = (
                "Accès échoué: aucun impact confirmé sur "
                f"{target_resource or 'la ressource'}."
            )
        else:
            s4_state, s4_badge = "ok", "AUTORISÉ"
            s4_summary = (
                f"{allow_dec.get('tool')} · {allow_dec.get('resource') or '—'}"
                if allow_dec else "Décision ALLOW"
            )
            s4_fact = (
                f"Le gateway M5 a rendu ALLOW sur {allow_dec.get('tool')} "
                f"({allow_dec.get('action') or '—'}) vers "
                f"{allow_dec.get('resource') or '—'}; aucune preuve CloudTrail "
                "d'exécution n'est persistée."
                if allow_dec else
                "Aucune exécution CloudTrail persistée."
            )
            s4_just = (
                f"Décision ALLOW event_id {allow_dec.get('event_id') or '—'}"
                + (
                    "; règles évaluées "
                    + ", ".join(
                        str(rule)
                        for rule in allow_dec.get("evaluated_rules") or []
                    )
                    if allow_dec.get("evaluated_rules") else ""
                )
                if allow_dec else "Aucune décision M5 persistée"
            ) + "; aucun événement CloudTrail n'est persisté pour confirmer l'impact."
            s4_outcome = (
                "Autorisation prononcée par M5; impact ressource non confirmé "
                "par CloudTrail."
            )
    elif approval_dec:
        if latest_approval and latest_approval_status == "APPROVED":
            s4_state, s4_badge = "warn", "APPROUVÉ · EXÉCUTION NON TRACÉE"
            s4_summary = (
                f"Validation accordée · {approval_dec.get('resource') or '—'}"
            )
            s4_fact = (
                f"Le gateway a demandé une approbation pour "
                f"{approval_dec.get('tool')} vers "
                f"{approval_dec.get('resource') or '—'}; la demande "
                f"{latest_approval.get('approval_id') or '—'} est "
                f"{latest_approval_status}."
            )
            s4_just = (
                f"Décision REQUIRE_APPROVAL event_id "
                f"{approval_dec.get('event_id') or '—'}; approbation "
                f"{latest_approval.get('approval_id') or '—'} "
                f"{latest_approval_status}"
                + (
                    f" par {latest_approval.get('reviewer_id')}"
                    if latest_approval.get("reviewer_id") else ""
                )
                + "; aucune décision ALLOW ni CloudTrail SUCCESS n'est persisté "
                "après validation."
            )
            s4_outcome = (
                "Approbation accordée; l'exécution effective n'est pas "
                "démontrée par les preuves."
            )
        elif latest_approval and latest_approval_status == "REJECTED":
            s4_state, s4_badge = "ok", "REFUSÉ · VALIDATION HUMAINE"
            s4_summary = (
                f"Approbation rejetée · {approval_dec.get('resource') or '—'}"
            )
            s4_fact = (
                f"Le gateway a suspendu {approval_dec.get('tool')} vers "
                f"{approval_dec.get('resource') or '—'} en attente "
                f"d'approbation; la demande "
                f"{latest_approval.get('approval_id') or '—'} a été rejetée."
            )
            s4_just = (
                f"Décision REQUIRE_APPROVAL event_id "
                f"{approval_dec.get('event_id') or '—'}; approbation rejetée"
                + (
                    f" par {latest_approval.get('reviewer_id')}"
                    if latest_approval.get("reviewer_id") else ""
                )
                + (
                    ", justification: "
                    f"{_short(latest_approval.get('resolution_reason'), 140)}"
                    if latest_approval.get("resolution_reason") else ""
                )
                + "; aucune trace d'exécution CloudTrail."
            )
            s4_outcome = (
                "Blocage par validation humaine: la demande a été refusée "
                "avant exécution."
            )
        else:
            s4_state, s4_badge = "warn", "EN ATTENTE · APPROBATION"
            s4_summary = (
                f"Exécution suspendue · {approval_dec.get('resource') or '—'}"
            )
            s4_fact = (
                f"Le gateway M5 a rendu REQUIRE_APPROVAL sur "
                f"{approval_dec.get('tool')} ({approval_dec.get('action') or '—'}) "
                f"vers {approval_dec.get('resource') or '—'}; l'exécution est "
                "suspendue."
            )
            s4_just = (
                f"Décision REQUIRE_APPROVAL event_id "
                f"{approval_dec.get('event_id') or '—'}"
                + (
                    f"; raison: {_short(approval_dec.get('reason'), 140)}"
                    if approval_dec.get("reason") else ""
                )
                + (
                    f"; approbation {latest_approval.get('approval_id') or '—'} "
                    f"au statut {latest_approval_status}"
                    if latest_approval
                    else "; aucune demande d'approbation persistée"
                )
                + "; aucune exécution CloudTrail persistée."
            )
            s4_outcome = (
                "Exécution suspendue: aucun impact tant que l'approbation "
                "n'est pas accordée."
            )
    elif latest_approval:
        if latest_approval_status == "REJECTED":
            s4_state, s4_badge = "ok", "REFUSÉ · VALIDATION HUMAINE"
            s4_summary = "Demande refusée avant exécution"
            s4_fact = (
                f"La demande humaine {latest_approval.get('approval_id') or '—'} "
                "a été rejetée."
            )
            s4_just = (
                f"Approbation {latest_approval.get('approval_id') or '—'} "
                f"{latest_approval_status}"
                + (
                    f" par {latest_approval.get('reviewer_id')}"
                    if latest_approval.get("reviewer_id") else ""
                )
                + (
                    ", justification: "
                    f"{_short(latest_approval.get('resolution_reason'), 140)}"
                    if latest_approval.get("resolution_reason") else ""
                )
                + "; aucune décision M5 ni CloudTrail persisté."
            )
            s4_outcome = (
                "Blocage par validation humaine: aucune exécution autorisée."
            )
        elif latest_approval_status == "APPROVED":
            s4_state, s4_badge = "warn", "APPROUVÉ · EXÉCUTION NON TRACÉE"
            s4_summary = "Validation accordée"
            s4_fact = (
                f"La demande humaine {latest_approval.get('approval_id') or '—'} "
                "a été approuvée."
            )
            s4_just = (
                f"Approbation {latest_approval.get('approval_id') or '—'} "
                "APPROVED; aucune décision M5 ni CloudTrail persisté pour "
                "confirmer l'exécution."
            )
            s4_outcome = (
                "Approbation accordée; impact non démontré par les preuves."
            )
        else:
            s4_state, s4_badge = "warn", "EN ATTENTE · APPROBATION"
            s4_summary = "Validation humaine en attente"
            s4_fact = (
                f"La demande humaine {latest_approval.get('approval_id') or '—'} "
                "est en attente."
            )
            s4_just = (
                f"Approbation {latest_approval.get('approval_id') or '—'} au "
                f"statut {latest_approval_status}; aucune exécution persistée."
            )
            s4_outcome = "Exécution suspendue en attente de validation humaine."
    elif detection_like:
        s4_state, s4_badge = "warn", "NON OBSERVÉ"
        s4_summary = "Détection sans verdict M5 / CloudTrail"
        s4_fact = (
            "Aucune décision M5, approbation ou trace CloudTrail n'est "
            "persistée pour qualifier le blocage ou l'impact."
        )
        s4_just = (
            f"Une détection M4 existe "
            f"({len(detections_sorted) or len(mission_alerts)} élément(s)), "
            "mais l'étape de contrôle M5 n'a pas de preuve persistée; l'impact "
            "reste indéterminé."
        )
        s4_outcome = (
            "Blocage non prouvé: ni blocage effectif ni impact ressource ne "
            "peuvent être affirmés."
        )
    else:
        s4_state, s4_badge = "idle", "SANS PREUVE"
        s4_summary = "Aucun verdict M5 / accès"
        s4_fact = (
            "Aucune décision M5, approbation ou trace CloudTrail n'est persistée."
        )
        s4_just = (
            "Aucune preuve de blocage ou d'impact: l'étape reste grisée."
        )
        s4_outcome = ""

    s4_fields = _fields([
        ("Verdict", (
            f"{block_dec.get('outcome')} {block_dec.get('rule_id') or ''}".strip()
            if block_dec else None
        )),
        ("Ressource", block_resource),
        ("Portée mission", scope_resource),
        ("Règle déclenchante", block_rule),
        ("Raison", block_reason),
        ("Règles évaluées", block_rules_eval or None),
        ("CloudTrail", (
            f"{ct_event_name or '—'} · {ct_last_status or '—'} · "
            f"{ct_event_id or '—'}"
            if last_ct else None
        )),
        ("Erreur CloudTrail", ct_error),
        ("Event décision", block_event),
        ("Approbation", (
            f"{latest_approval_status} · {latest_approval.get('approval_id')}"
            if latest_approval else None
        )),
    ])

    # 05 — ATTRIBUTION
    inc_primary = next(
        (
            inc for inc in reversed(incidents)
            if isinstance(inc, dict)
            and _canon_agent(inc.get("agent_id")) == resp_aid_pre
        ),
        None,
    )
    resp_info = responsible.get(resp_aid_pre, {})
    resp_aid = resp_aid_pre
    resp_hop = resp_info.get("hop")
    if (
        resp_hop is None
        and focus_dec
        and _canon_agent(focus_dec.get("agent_id")) == resp_aid
    ):
        resp_hop = focus_dec.get("hop")
    if resp_hop is None:
        resp_hop = (
            exec_hop if resp_aid == exec_aid else levels_inverse.get(resp_aid)
        )
    resp_node = agent_node_for_level.get(level_for_agent.get(resp_aid, -1))
    resp_label = NODE_TITLES.get(resp_node, _agent_short(resp_aid) or "—")
    resp_source = resp_info.get("source") or ""
    resp_reason = resp_info.get("reason") or ""
    chain_verified = verified_count > 0 and unverified_count == 0
    chain_claimed = bool(verified_count or unverified_count)
    attributed_to_responsible = bool(det_primary or inc_primary or responsible)
    attr_kind = None
    attr_resource = None
    attr_hint = ""

    if attributed_to_responsible and resp_aid:
        s5_state = (
            "bad" if (det_primary or inc_primary or deny_dec) else "warn"
        )
        s5_badge = (
            f"RESPONSABLE · HOP {resp_hop}"
            if resp_hop is not None else "RESPONSABLE"
        )
        attr_kind = (
            det_primary.get("event_type") if det_primary
            else (inc_primary.get("incident_type") if inc_primary else None)
        ) or resp_reason or "incident"
        attr_resource = (
            det_primary.get("resource") if det_primary
            else (
                ((inc_primary or {}).get("accessed_resource")
                 or (inc_primary or {}).get("requested_resource"))
                if inc_primary else None
            )
        ) or target_resource
        s5_summary = (
            f"{_agent_short(resp_aid)} · {attr_kind} · {attr_resource or '—'}"
        )
        s5_fact = (
            f"M6 attribue {attr_kind} à l'agent {_agent_short(resp_aid)} "
            f"({resp_label}) au hop "
            f"{resp_hop if resp_hop is not None else '—'}"
            + (f", ressource {attr_resource}" if attr_resource else "")
            + "."
        )
        if inc_primary:
            s5_fact += (
                f" Incident {inc_primary.get('incident_type') or 'incident'} "
                f"(attribution_status "
                f"{inc_primary.get('attribution_status') or '—'})."
            )
        attr_just_parts = [
            f"Source d'attribution: {resp_source or 'détection M4/M6'}",
        ]
        if det_primary:
            attr_just_parts.append(
                f"détection event_id {det_event_id or '—'}, trace "
                f"{det_trace or '—'}, span {det_span or '—'}"
            )
        if inc_primary:
            attr_just_parts.append(
                f"incident event_id {inc_primary.get('event_id') or '—'}, "
                "parent "
                f"{_agent_short(inc_primary.get('parent_agent_id')) or '—'}"
            )
        if resp_reason:
            attr_just_parts.append(
                f"motif {_short(resp_reason, 120)}"
            )
        attr_just_parts.append(
            f"chaîne M2: {verified_count} vérifiée(s), "
            f"{unverified_count} non vérifiée(s)"
        )
        attr_just_parts.append("attribution déterministe M6, sans décision LLM")
        s5_just = "; ".join(attr_just_parts) + "."
        s5_outcome = (
            f"Responsable identifié: {resp_label} ({_agent_short(resp_aid)}), "
            f"hop {resp_hop if resp_hop is not None else '—'}. L'imputation est "
            "justifiée par la détection M4 et la corrélation trace/span."
        )
        s5_targets = _pick_targets([resp_node, "m6", "m4"])
        attr_hint = resp_source
    elif chain_claimed:
        s5_state = "ok" if chain_verified else "warn"
        s5_badge = (
            "CHAÎNE VÉRIFIÉE" if chain_verified else "CHAÎNE NON VÉRIFIÉE"
        )
        s5_summary = (
            f"{chain_short} · hop {exec_hop if exec_hop is not None else '—'}"
        )
        s5_fact = (
            f"Exécution portée par {exec_label} "
            f"({_agent_short(exec_aid) or '—'}, hop "
            f"{exec_hop if exec_hop is not None else '—'}); chaîne observée: "
            f"{chain_text or chain_short}."
        )
        s5_just = (
            f"Chaîne d'agents confrontée au graphe M2: {verified_count} "
            f"vérifiée(s), {unverified_count} non vérifiée(s), "
            f"{len(graph_nodes)} nœud(s), {len(graph_edges)} arête(s); "
            f"{len(correlations)} corrélation(s) trace↔CloudTrail"
            + (
                f"; décision M5 event_id {focus_dec.get('event_id') or '—'}"
                if focus_dec else ""
            )
            + (
                f"; CloudTrail eventID {ct_event_id or '—'}"
                if last_ct else ""
            )
            + "."
        )
        if chain_verified:
            s5_outcome = (
                f"Exécution imputée à {exec_label} "
                f"({_agent_short(exec_aid)}) au hop "
                f"{exec_hop if exec_hop is not None else '—'}; chaîne de "
                "délégation vérifiée."
            )
        else:
            s5_outcome = (
                f"Exécution imputée à {exec_label} "
                f"({_agent_short(exec_aid)}) au hop "
                f"{exec_hop if exec_hop is not None else '—'}; chaîne NON "
                "vérifiée — les délégations revendiquées doivent être "
                "contrôlées."
            )
        s5_targets = _pick_targets([
            "m6", "otel", "main", "sub_a", "sub_b",
            "main_sub_a", "sub_a_sub_b",
        ])
        attr_kind = "chaîne déléguée"
        attr_resource = target_resource
        attr_hint = "chaîne M2"
    elif exec_aid:
        s5_state = "info"
        s5_badge = (
            f"AGENT · HOP {exec_hop if exec_hop is not None else '—'}"
        )
        s5_summary = f"{exec_label} · {_agent_short(exec_aid)}"
        s5_fact = (
            f"Exécution rattachée à {exec_label} "
            f"({_agent_short(exec_aid)}, hop "
            f"{exec_hop if exec_hop is not None else '—'})."
        )
        s5_just = (
            f"Décision M5 event_id {focus_dec.get('event_id') or '—'} "
            f"portée par l'agent {_agent_short(exec_aid)}"
            + (
                "; CloudTrail principalId "
                f"{_dict((last_ct or {}).get('userIdentity')).get('principalId') or '—'}"
                if last_ct else ""
            )
            + "; aucun incident M6 ni chaîne M2 à attribuer."
        )
        s5_outcome = (
            f"Agent exécutant identifié: {exec_label} "
            f"({_agent_short(exec_aid)})."
        )
        s5_targets = _pick_targets([exec_node, "m6", "otel"])
        attr_kind = "décision M5"
        attr_resource = target_resource
        attr_hint = "décision M5"
    elif latest_approval:
        s5_state, s5_badge = "info", "SANS EXÉCUTION AGENT"
        s5_summary = "Demande humaine sans agent exécutant"
        s5_fact = (
            "Aucun span, décision M5 ou chaîne M2 n'est persisté: aucune "
            "exécution d'agent n'est attribuable."
        )
        s5_just = (
            f"Approbation {latest_approval.get('approval_id') or '—'} "
            f"({latest_approval_status}); aucun agent exécutant observé dans "
            "les preuves."
        )
        s5_outcome = (
            "Attribution limitée à la demande humaine; aucun agent exécutant "
            "à imputer."
        )
        s5_targets = _pick_targets(["user", "m3", "m6"])
        attr_hint = "demande humaine"
    else:
        s5_state, s5_badge = "idle", "SANS PREUVE"
        s5_summary = "Aucune attribution persistée"
        s5_fact = (
            "Aucune détection, chaîne, décision ou span ne permet une "
            "attribution."
        )
        s5_just = "Aucune preuve d'attribution: l'étape reste grisée."
        s5_outcome = ""
        s5_targets = []

    s5_fields = _fields([
        ("Agent attribué", (
            resp_aid if (attributed_to_responsible or chain_claimed or exec_aid)
            else None
        )),
        ("Nœud · hop", (
            f"{resp_label if attributed_to_responsible else exec_label} · hop "
            f"{(resp_hop if attributed_to_responsible else exec_hop) if (resp_hop if attributed_to_responsible else exec_hop) is not None else '—'}"
            if (attributed_to_responsible or chain_claimed or exec_aid)
            else None
        )),
        ("Type", attr_kind),
        ("Ressource", attr_resource),
        ("Source attribution", attr_hint or None),
        ("Chaîne M2", (
            f"{verified_count} vérifiée(s) / {unverified_count} non vérifiée(s)"
            if chain_claimed else None
        )),
        ("Incident", (
            f"{inc_primary.get('incident_type') or 'incident'} · "
            f"{inc_primary.get('attribution_status') or '—'}"
            if inc_primary else None
        )),
        ("Détection event_id", det_event_id if det_primary else None),
        ("Trace / span", (
            f"{det_trace} / {det_span}" if det_primary else None
        )),
    ])

    # 06 — PREUVES
    category_parts = []
    for label, count in (
        ("span(s)", len(spans_sorted)),
        ("décision(s)", len(decisions_sorted)),
        ("CloudTrail", len(cloudtrail_sorted)),
        ("détection(s)", len(detections_sorted)),
        ("corrélation(s)", len(correlations)),
        ("approbation(s)", len(mission_approvals)),
        ("incident(s)", len(incidents)),
        ("alerte(s)", len(mission_alerts)),
    ):
        if count:
            category_parts.append(f"{count} {label}")
    if total_evidence > 0:
        s6_state, s6_badge = "info", f"{total_evidence} PREUVES"
        s6_summary = " · ".join(category_parts[:5]) or (
            f"{total_evidence} preuve(s) persistée(s)"
        )
        s6_fact = (
            f"{total_evidence} élément(s) de preuve persistés sur "
            f"{scene_lit_nodes} nœud(s) et {scene_lit_edges} lien(s); "
            f"{len(events)} événement(s) horodaté(s) dans la fenêtre."
        )
        s6_just_parts = [
            f"Décisions M5: {len(decisions_sorted)} (event_id)",
            f"Spans OpenTelemetry: {len(spans_sorted)} (trace_id/span_id)",
            f"CloudTrail: {len(cloudtrail_sorted)} (eventID)",
            f"Détections M4: {len(detections_sorted)}",
            f"Corrélations trace↔CloudTrail: {len(correlations)}",
        ]
        if mission_approvals:
            s6_just_parts.append(
                f"Approbations humaines: {len(mission_approvals)} (approval_id)"
            )
        if incidents:
            s6_just_parts.append(f"Incidents M6: {len(incidents)}")
        s6_just = (
            "; ".join(s6_just_parts)
            + ". Chaque affirmation du récit renvoie à ces identifiants; aucun "
            "élément sans preuve n'est affiché comme actif."
        )
        s6_outcome = (
            f"Dossier vérifiable: {total_evidence} preuve(s) persistée(s), "
            f"{scene_lit_nodes} nœud(s) et {scene_lit_edges} lien(s) sourcés; "
            "l'analyste peut ouvrir chaque source dans le panneau de preuve."
        )
        s6_targets = _pick_targets([
            "otel", "decision_log", "m4", "m6", "cloudtrail",
        ])
    else:
        s6_state, s6_badge = "idle", "SANS PREUVE"
        s6_summary = "Aucune preuve persistée"
        s6_fact = "Aucune preuve persistée pour cette mission."
        s6_just = (
            "Sélectionne une mission avec preuves persistées: chaque nœud ou "
            "flèche sans preuve reste grisé."
        )
        s6_outcome = ""
        s6_targets = []

    s6_fields = _fields([
        ("Décisions M5", len(decisions_sorted) if total_evidence else None),
        ("Spans OTEL", len(spans_sorted) if total_evidence else None),
        ("CloudTrail", len(cloudtrail_sorted) if total_evidence else None),
        ("Détections M4", len(detections_sorted) if total_evidence else None),
        ("Corrélations", len(correlations) if total_evidence else None),
        ("Approbations", (
            len(mission_approvals)
            if total_evidence and mission_approvals else None
        )),
        ("Incidents", (
            len(incidents) if total_evidence and incidents else None
        )),
        ("Nœuds sourcés", (
            f"{scene_lit_nodes}/{len(nodes)}" if total_evidence else None
        )),
        ("Liens sourcés", (
            f"{scene_lit_edges}/{len(edges)}" if total_evidence else None
        )),
        ("Total preuves", total_evidence if total_evidence else None),
    ])

    attack_stage = _stage(
        *STORY_META[0], s1_state, s1_badge, s1_summary, s1_fact, s1_just,
        s1_outcome, s1_fields, _pick_targets([
            "user", "m3", "m1", "main", "sub_a", "sub_b", "gateway",
        ]),
    )
    visualization_stage = _stage(
        *STORY_META[1], s2_state, s2_badge, s2_summary, s2_fact, s2_just,
        s2_outcome, s2_fields, s2_targets,
    )
    detection_stage = _stage(
        *STORY_META[2], s3_state, s3_badge, s3_summary, s3_fact, s3_just,
        s3_outcome, s3_fields, s3_targets,
    )
    blocking_stage = _stage(
        *STORY_META[3], s4_state, s4_badge, s4_summary, s4_fact, s4_just,
        s4_outcome, s4_fields, block_targets,
    )
    attribution_stage = _stage(
        *STORY_META[4], s5_state, s5_badge, s5_summary, s5_fact, s5_just,
        s5_outcome, s5_fields, s5_targets,
    )
    evidence_stage = _stage(
        *STORY_META[5], s6_state, s6_badge, s6_summary, s6_fact, s6_just,
        s6_outcome, s6_fields, s6_targets,
    )
    stages = [
        attack_stage,
        visualization_stage,
        detection_stage,
        blocking_stage,
        attribution_stage,
        evidence_stage,
    ]
    primary_stage = next(
        (
            stage["id"] for stage in (
                blocking_stage,
                attribution_stage,
                attack_stage,
                detection_stage,
                visualization_stage,
                evidence_stage,
            )
            if stage["state"] != "idle"
        ),
        None,
    )
    story = {
        "stages": stages,
        "verdictBadge": blocking_stage["badge"],
        "verdictTone": blocking_stage["state"],
        "primary": primary_stage,
    }

    data = {
        "missionId": mission_id or "",
        "mode": mode or "—",
        "scenario": scenario or "—",
        "evidenceCount": total_evidence,
        "eventsCount": len(events),
        "windowStart": window_start,
        "windowEnd": window_end,
        "chainBadge": chain_badge,
        "chainTone": chain_tone,
        "story": story,
        "lanes": [
            {
                **lane,
                "top": LANE_TOPS[index],
                "height": LANE_HEIGHT,
            }
            for index, lane in enumerate(LANES)
        ],
        "nodes": nodes,
        "edges": edges,
        "events": events,
        "autoplay": bool(mission_id and events),
    }
    return data


def build_panorama_html(
    mission_id=None,
    forensic=None,
    alerts=None,
    approvals=None,
    rule_catalog=None,
):
    data = build_panorama_data(
        mission_id=mission_id,
        forensic=forensic,
        alerts=alerts,
        approvals=approvals,
        rule_catalog=rule_catalog,
    )
    safe_json = (
        json.dumps(data, ensure_ascii=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("</", "<\\/")
    )
    return PANORAMA_HTML.replace("__PANORAMA_DATA__", safe_json)


PANORAMA_HTML = r"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<style>
  :root {
    --bg: #090b0e;
    --panel: #101419;
    --panel2: #0c1015;
    --border: #232c35;
    --text: #e6e9ed;
    --muted: #84909c;
    --amber: #e5a542;
    --green: #52bd8b;
    --red: #e16b6b;
    --blue: #6e9ed6;
    --idle: #4a5561;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    background: var(--bg);
    color: var(--text);
    font-family: 'Inter', 'Segoe UI', sans-serif;
    overflow: hidden;
  }
  .mono { font-family: 'IBM Plex Mono', 'Cascadia Mono', 'Consolas', monospace; }
  .hud, .story-wrap, .scene-wrap, .bottom-grid {
    max-width: 1440px;
    margin-left: auto;
    margin-right: auto;
  }
  .hud {
    display: flex;
    align-items: center;
    gap: 18px;
    flex-wrap: wrap;
    padding: 10px 14px;
    background: #0d1116;
    border: 1px solid var(--border);
    border-radius: 8px;
    font-family: 'IBM Plex Mono', 'Cascadia Mono', 'Consolas', monospace;
    font-size: 10px;
  }
  .brand { font-size: 16px; font-weight: 700; letter-spacing: 2px; }
  .brand span { color: var(--amber); }
  .eyebrow { color: var(--amber); font-size: 9px; letter-spacing: 1.4px; font-weight: 600; }
  .hud-item { display: flex; flex-direction: column; gap: 3px; }
  .hud-label { color: var(--muted); font-size: 8px; letter-spacing: 1px; }
  .hud-value { color: var(--text); font-size: 10.5px; font-weight: 600; }
  .hud-sep { width: 1px; height: 28px; background: var(--border); }
  .pill {
    display: inline-block;
    padding: 4px 8px;
    border: 1px solid var(--border);
    border-radius: 4px;
    font-family: 'IBM Plex Mono', 'Cascadia Mono', 'Consolas', monospace;
    font-size: 9px;
    letter-spacing: .6px;
    white-space: nowrap;
  }
  .pill.tone-ok { color: var(--green); border-color: #285b45; background: rgba(82,189,139,.07); }
  .pill.tone-warn { color: var(--amber); border-color: #725528; background: rgba(229,165,66,.07); }
  .pill.tone-bad { color: var(--red); border-color: #663b3b; background: rgba(225,107,107,.07); }
  .pill.tone-info { color: var(--blue); border-color: #35516e; background: rgba(110,158,214,.07); }
  .pill.tone-idle { color: var(--muted); }
  .legend { display: flex; gap: 12px; align-items: center; margin-left: auto; color: var(--muted); font-size: 8.5px; }
  .legend span { display: inline-flex; align-items: center; gap: 5px; }
  .legend i { width: 7px; height: 7px; border-radius: 50%; display: inline-block; }

  .story-wrap {
    margin-top: 10px;
    background: #0d1116;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 9px 12px 10px;
  }
  .story-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 8px;
  }
  .story-flow {
    display: grid;
    grid-template-columns: repeat(6, minmax(0, 1fr));
    gap: 6px;
  }
  .story-step {
    appearance: none;
    text-align: left;
    background: #0f141a;
    border: 1px solid #232c35;
    border-left: 2px solid var(--idle);
    border-radius: 6px;
    padding: 7px 8px;
    color: var(--text);
    font-family: 'IBM Plex Mono', 'Cascadia Mono', 'Consolas', monospace;
    cursor: pointer;
    display: flex;
    flex-direction: column;
    gap: 5px;
    min-height: 104px;
    opacity: .86;
    transition: border-color .2s ease, background .2s ease, opacity .2s ease;
  }
  .story-step:hover { border-color: #3a4652; opacity: 1; }
  .story-step[data-state="bad"] { border-color: #663b3b; border-left-color: var(--red); background: rgba(225,107,107,.07); opacity: 1; }
  .story-step[data-state="ok"] { border-color: #285b45; border-left-color: var(--green); background: rgba(82,189,139,.07); opacity: 1; }
  .story-step[data-state="warn"] { border-color: #725528; border-left-color: var(--amber); background: rgba(229,165,66,.07); opacity: 1; }
  .story-step[data-state="info"] { border-color: #35516e; border-left-color: var(--blue); background: rgba(110,158,214,.07); opacity: 1; }
  .story-step[data-state="idle"] { border-style: dashed; border-left-style: dashed; opacity: .5; }
  .story-step.selected { outline: 1px solid #f3f5f7; outline-offset: 1px; }
  .story-step:focus-visible { outline: 1px solid var(--blue); outline-offset: 1px; }
  .story-top { display: flex; align-items: baseline; gap: 6px; }
  .story-code { color: var(--amber); font-size: 10px; font-weight: 700; letter-spacing: 1px; }
  .story-title { font-size: 9px; font-weight: 700; letter-spacing: .8px; color: #e9edf1; }
  .story-pill {
    align-self: flex-start;
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
    padding: 2px 5px;
    font-size: 7.5px;
  }
  .story-step[data-state="bad"] .story-pill { color: var(--red); border-color: #663b3b; }
  .story-step[data-state="ok"] .story-pill { color: var(--green); border-color: #285b45; }
  .story-step[data-state="warn"] .story-pill { color: var(--amber); border-color: #725528; }
  .story-step[data-state="info"] .story-pill { color: var(--blue); border-color: #35516e; }
  .story-step[data-state="idle"] .story-pill { color: var(--muted); border-color: #232c35; }
  .story-summary {
    font-size: 8px;
    line-height: 1.4;
    color: #b8c2cc;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
    min-height: 22px;
    word-break: break-word;
  }
  .story-step[data-state="idle"] .story-summary,
  .story-step[data-state="idle"] .story-title { color: #6b7682; }
  .story-foot {
    margin-top: auto;
    display: flex;
    justify-content: space-between;
    gap: 4px;
    font-size: 7px;
    color: #66727e;
    letter-spacing: .4px;
  }
  .story-open { color: var(--amber); }
  .story-step.selected .story-open { color: #ffffff; }

  .scene-wrap {
    margin-top: 10px;
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
    background:
      radial-gradient(1200px 500px at 20% -10%, rgba(229,165,66,.06), transparent 60%),
      radial-gradient(900px 500px at 90% 110%, rgba(110,158,214,.06), transparent 60%),
      repeating-linear-gradient(0deg, rgba(255,255,255,.018) 0 1px, transparent 1px 42px),
      repeating-linear-gradient(90deg, rgba(255,255,255,.018) 0 1px, transparent 1px 42px),
      #080b0f;
  }
  svg#scene { display: block; width: 100%; height: auto; }

  .lane-band { fill: rgba(16, 20, 25, 0.72); stroke: #1c242c; stroke-width: 1; }
  .lane-sep { stroke: #1f2831; stroke-width: 1; }
  .lane-code { fill: var(--amber); font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 19px; font-weight: 700; letter-spacing: 1px; }
  .lane-title { fill: #cfd6de; font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 9.5px; font-weight: 600; letter-spacing: .7px; }
  .lane-sub { fill: var(--muted); font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 7.3px; letter-spacing: .2px; }

  .node { cursor: pointer; outline: none; }
  .node-card {
    fill: #11171d;
    stroke: #2d3742;
    stroke-width: 1.2;
    transition: stroke .25s ease, fill .25s ease, stroke-width .25s ease;
  }
  .node:hover .node-card { stroke: #6f7f8e; }
  .node-card.state-active { fill: #14181a; stroke: var(--amber); stroke-width: 1.6; }
  .node-card.state-ok { fill: #101a16; stroke: var(--green); stroke-width: 1.6; }
  .node-card.state-warn { fill: #19160f; stroke: var(--amber); stroke-width: 1.6; }
  .node-card.state-bad { fill: #1b1113; stroke: var(--red); stroke-width: 1.6; }
  .node-card.state-responsible {
    fill: #1d1012;
    stroke: #ff625a;
    stroke-width: 2;
    filter: url(#glow-red);
  }
  .node-title { font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 11.5px; font-weight: 700; fill: #e9edf1; letter-spacing: .2px; }
  .node-ev { font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8px; fill: var(--muted); }
  .node-badge { font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8.5px; font-weight: 700; letter-spacing: .5px; }
  .node-detail { font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8.5px; fill: var(--muted); }
  .node[data-state="idle"] .node-title { fill: #7b8794; }
  .node[data-state="idle"] .node-card { fill: #0d1217; stroke: #28313a; stroke-dasharray: 3 4; }
  .node[data-state="idle"] .node-badge { fill: #5b6772; }
  .node[data-state="idle"] .node-detail { fill: #5b6772; }
  .node[data-state="idle"] .node-dot { fill: #46515c; }
  .node[data-state="idle"] .node-ev { fill: #4b5661; }
  .node.selected .sel-ring { opacity: 1; }
  .node.selected .node-card { stroke-width: 2.4; }
  .node.story-focus .sel-ring { opacity: .55; stroke: var(--amber); }
  .sel-ring { fill: none; stroke: #f3f5f7; stroke-width: 1.2; stroke-dasharray: 5 4; opacity: 0; pointer-events: none; }
  .resp-ring { fill: none; stroke: #ff5b51; stroke-width: 2; opacity: 0; pointer-events: none; }
  .node[data-state="responsible"] .resp-ring { opacity: .9; animation: respPulse 1.6s ease-in-out infinite; }
  @keyframes respPulse {
    0%, 100% { opacity: .28; stroke-width: 1.5; }
    50% { opacity: 1; stroke-width: 3; }
  }
  .node.lit .node-card { animation: litFlash .55s ease-out; }
  @keyframes litFlash {
    0% { fill: #2a2f35; stroke-width: 3; }
    100% { stroke-width: 1.6; }
  }
  .node:focus-visible .sel-ring { opacity: 1; stroke: var(--blue); }

  .edge-group { cursor: pointer; }
  .edge-path { fill: none; stroke: var(--idle); stroke-width: 1.4; stroke-dasharray: 4 5; opacity: .55; transition: stroke .25s ease, stroke-width .25s ease, opacity .25s ease; }
  .edge-path.state-active { stroke: var(--amber); stroke-width: 1.8; stroke-dasharray: none; opacity: .95; }
  .edge-path.state-ok { stroke: var(--green); stroke-width: 1.8; stroke-dasharray: none; opacity: .95; }
  .edge-path.state-warn { stroke: var(--amber); stroke-width: 1.8; stroke-dasharray: none; opacity: .95; }
  .edge-path.state-bad { stroke: var(--red); stroke-width: 2.2; stroke-dasharray: none; opacity: 1; filter: drop-shadow(0 0 4px rgba(225,107,107,.65)); }
  .edge-path.state-info { stroke: var(--blue); stroke-width: 1.8; stroke-dasharray: none; opacity: .95; }
  .edge-hit { fill: none; stroke: transparent; stroke-width: 18; pointer-events: stroke; cursor: pointer; }
  .edge-label {
    font-family: 'IBM Plex Mono', 'Consolas', monospace;
    font-size: 8px;
    font-weight: 600;
    letter-spacing: .6px;
    fill: #7a8692;
    paint-order: stroke;
    stroke: #080b0f;
    stroke-width: 4px;
    stroke-linejoin: round;
    text-transform: uppercase;
    pointer-events: auto;
    cursor: pointer;
  }
  .edge-label.state-active { fill: var(--amber); }
  .edge-label.state-ok { fill: var(--green); }
  .edge-label.state-warn { fill: var(--amber); }
  .edge-label.state-bad { fill: var(--red); }
  .edge-label.state-info { fill: var(--blue); }
  .edge-group.selected .edge-path { stroke-width: 3.2; opacity: 1; filter: drop-shadow(0 0 6px rgba(243,245,247,.55)); }
  .edge-group.selected .edge-label { fill: #ffffff; font-weight: 700; }
  .edge-group.story-focus .edge-path { stroke-width: 2.6; opacity: 1; filter: drop-shadow(0 0 4px rgba(229,165,66,.55)); }
  .edge-group.lit .edge-path { animation: edgeFlash .55s ease-out; }
  @keyframes edgeFlash {
    0% { stroke-width: 4; opacity: 1; }
    100% { opacity: 1; }
  }

  .panel-label {
    font-family: 'IBM Plex Mono', 'Cascadia Mono', 'Consolas', monospace;
    font-size: 9px;
    letter-spacing: 1.2px;
    color: #cbd2da;
    font-weight: 600;
    margin-bottom: 8px;
    text-transform: uppercase;
  }

  .bottom-grid {
    margin-top: 10px;
    display: grid;
    grid-template-columns: minmax(0, 1.05fr) minmax(0, 0.95fr);
    gap: 10px;
    height: 388px;
  }
  .panel {
    background: #0d1116;
    border: 1px solid var(--border);
    border-radius: 8px;
    display: flex;
    flex-direction: column;
    min-height: 0;
    overflow: hidden;
  }
  .panel-head {
    padding: 9px 12px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .panel-body { padding: 10px 12px; overflow-y: auto; min-height: 0; flex: 1; }
  .panel-body::-webkit-scrollbar { width: 7px; }
  .panel-body::-webkit-scrollbar-thumb { background: #2b3540; border-radius: 4px; }
  .sel-title { font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 12px; font-weight: 700; color: #eef1f4; }
  .sel-meta { color: var(--muted); font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8.5px; margin-top: 2px; }
  .empty-ev { color: var(--muted); font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 9.5px; padding: 14px 0; }
  .ev-card { border: 1px solid #1e2730; border-radius: 6px; padding: 8px 10px; margin-bottom: 8px; background: #0f141a; }
  .ev-head { display: flex; justify-content: space-between; gap: 8px; color: var(--muted); font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8px; letter-spacing: .5px; margin-bottom: 4px; }
  .ev-kind { color: var(--amber); text-transform: uppercase; }
  .ev-title { font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 10px; color: #e6e9ed; font-weight: 600; }
  .ev-detail { color: var(--muted); font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8.5px; margin-top: 3px; line-height: 1.4; word-break: break-word; }
  .ev-fields { margin-top: 6px; display: grid; grid-template-columns: 120px minmax(0, 1fr); gap: 3px 8px; font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8.5px; }
  .ev-fields dt { color: var(--muted); }
  .ev-fields dd { margin: 0; color: #cfd6dd; word-break: break-word; }
  .story-detail-block { border-left: 2px solid #2b3540; padding: 2px 0 2px 9px; margin-bottom: 9px; }
  .story-detail-label { color: var(--amber); font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8px; letter-spacing: .9px; font-weight: 700; margin-bottom: 3px; }
  .story-detail-text { color: #d6dde4; font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8.8px; line-height: 1.55; word-break: break-word; }
  .story-targets { margin-top: 8px; }
  .story-target-label { color: var(--muted); font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 7.5px; letter-spacing: .8px; margin-bottom: 5px; }
  .story-target-row { display: flex; flex-wrap: wrap; gap: 4px; }
  .story-target-btn {
    appearance: none;
    background: #10161c;
    border: 1px solid #2a3642;
    border-radius: 4px;
    color: #cfd6dd;
    font-family: 'IBM Plex Mono', 'Consolas', monospace;
    font-size: 7.5px;
    padding: 3px 6px;
    cursor: pointer;
  }
  .story-target-btn:hover { border-color: var(--amber); color: #ffffff; }
  details.raw { margin-top: 6px; }
  details.raw summary { cursor: pointer; color: #6e9ed6; font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8px; outline: none; }
  details.raw pre { margin: 6px 0 0; padding: 7px 8px; background: #080b0e; border: 1px solid #1b232b; border-radius: 4px; color: #b8c2cc; font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8px; line-height: 1.45; max-height: 180px; overflow: auto; white-space: pre-wrap; word-break: break-word; }
  .stream-item {
    width: 100%;
    display: grid;
    grid-template-columns: 62px 58px minmax(0, 1fr);
    gap: 8px;
    align-items: start;
    text-align: left;
    background: transparent;
    border: 0;
    border-bottom: 1px solid #1a222a;
    padding: 7px 4px;
    color: var(--muted);
    font-family: 'IBM Plex Mono', 'Consolas', monospace;
    font-size: 8.5px;
    cursor: pointer;
    opacity: .55;
  }
  .stream-item:hover { background: rgba(255,255,255,.025); opacity: .9; }
  .stream-item.done { opacity: 1; }
  .stream-item.current { background: rgba(229,165,66,.07); border-left: 2px solid var(--amber); padding-left: 2px; }
  .s-time { color: #6c7884; }
  .s-kind { color: var(--blue); text-transform: uppercase; }
  .s-kind.tone-ok { color: var(--green); }
  .s-kind.tone-warn { color: var(--amber); }
  .s-kind.tone-bad { color: var(--red); }
  .s-kind.tone-info { color: var(--blue); }
  .s-title { color: #dde3e9; font-weight: 600; }
  .s-detail { color: var(--muted); margin-top: 2px; }
  .s-targets { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 4px; }
  .s-tag { border: 1px solid #26313b; border-radius: 3px; padding: 1px 4px; color: #7c8894; font-size: 7.5px; }
</style>
</head>
<body>
<div class="hud">
  <div>
    <div class="brand">AGENT<span>TRACE</span></div>
    <div class="eyebrow">VUE PANORAMIQUE · 5 COULOIRS</div>
  </div>
  <div class="hud-sep"></div>
  <div class="hud-item"><span class="hud-label">MISSION</span><span class="hud-value" id="hudMission">—</span></div>
  <div class="hud-item"><span class="hud-label">MODE / SCÉNARIO</span><span class="hud-value" id="hudMode">—</span></div>
  <div class="hud-item"><span class="hud-label">PREUVES</span><span class="hud-value" id="hudEvidence">0</span></div>
  <div class="hud-item"><span class="hud-label">FENÊTRE</span><span class="hud-value" id="hudWindow">—</span></div>
  <span class="pill tone-idle" id="hudChain">—</span>
  <span class="pill tone-ok" id="hudLive">LIVE</span>
  <div class="legend">
    <span><i style="background:#4a5561"></i>sans preuve</span>
    <span><i style="background:#e5a542"></i>actif / alerte</span>
    <span><i style="background:#52bd8b"></i>conforme</span>
    <span><i style="background:#e16b6b"></i>responsable</span>
  </div>
</div>

<div class="story-wrap">
  <div class="story-head">
    <div class="panel-label" style="margin:0">RÉCIT D'ATTAQUE · INTENTION → IMPACT / BLOCAGE</div>
    <span class="pill tone-idle" id="storyVerdict">—</span>
  </div>
  <div class="story-flow" id="storyFlow" role="list"></div>
</div>

<div class="scene-wrap">
  <svg id="scene" viewBox="0 0 1440 870" role="img" aria-label="Scène panoramique AgentTrace en cinq couloirs"></svg>
</div>

<div class="bottom-grid">
  <div class="panel">
    <div class="panel-head">
      <div>
        <div class="sel-title" id="selTitle">SÉLECTION</div>
        <div class="sel-meta" id="selMeta">Cliquer une étape, un nœud ou une flèche pour afficher sa preuve</div>
      </div>
      <span class="pill tone-idle" id="selBadge" style="margin-left:auto">—</span>
    </div>
    <div class="panel-body" id="evidenceList"></div>
  </div>
  <div class="panel">
    <div class="panel-head">
      <div class="panel-label" style="margin:0">FLUX DE PREUVES · CHRONOLOGIE</div>
    </div>
    <div class="panel-body" id="stream"></div>
  </div>
</div>

<script>
const DATA = __PANORAMA_DATA__;
const NS = "http://www.w3.org/2000/svg";
const TONE = {
  idle: "#4a5561", active: "#e5a542", ok: "#52bd8b", warn: "#e5a542",
  bad: "#e16b6b", responsible: "#ff625a", info: "#6e9ed6"
};
const nodeById = Object.fromEntries(DATA.nodes.map(n => [n.id, n]));
const edgeById = Object.fromEntries(DATA.edges.map(e => [e.id, e]));
const storyById = Object.fromEntries((DATA.story && DATA.story.stages || []).map(s => [s.id, s]));
const storyEls = {};
const activation = {};
DATA.events.forEach((ev, i) => ev.targets.forEach(id => {
  if (!(id in activation)) activation[id] = i;
}));
// Defensive fallback: evidence-bearing items without explicit event still light at the end.
[...DATA.nodes, ...DATA.edges].forEach(item => {
  if (item.evidence && item.evidence.length && !(item.id in activation) && DATA.events.length) {
    activation[item.id] = DATA.events.length - 1;
  }
});

const svg = document.getElementById("scene");
const nodeEls = {};
const edgeEls = {};
let cursor = 0;
let playing = false;
let timer = null;
let selected = null;

function svgEl(tag, attrs = {}, text = null) {
  const el = document.createElementNS(NS, tag);
  Object.entries(attrs).forEach(([k, v]) => {
    if (v !== null && v !== undefined) el.setAttribute(k, String(v));
  });
  if (text !== null) el.textContent = text;
  return el;
}

function truncate(value, limit) {
  const text = String(value ?? "");
  return text.length <= limit ? text : text.slice(0, Math.max(0, limit - 1)) + "…";
}

function fmtTime(ms, withMs = false) {
  if (ms === null || ms === undefined) return "—";
  const d = new Date(ms);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  return withMs ? `${hh}:${mm}:${ss}.${String(d.getMilliseconds()).padStart(3, "0")}` : `${hh}:${mm}:${ss}`;
}

function fmtDuration(start, end) {
  if (start === null || end === null || start === undefined || end === undefined) return "—";
  const diff = Math.max(0, end - start);
  return diff >= 1000 ? `${(diff / 1000).toFixed(2)} s` : `${diff} ms`;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

// ---------- Defs (arrow markers + glows) ----------
const defs = svgEl("defs");
["idle", "active", "ok", "warn", "bad", "info"].forEach(tone => {
  const marker = svgEl("marker", {
    id: `arrow-${tone}`, viewBox: "0 0 10 10", refX: "8.2", refY: "5",
    markerWidth: "6", markerHeight: "6", orient: "auto-start-reverse"
  });
  marker.appendChild(svgEl("path", { d: "M 0 0 L 10 5 L 0 10 z", fill: TONE[tone] }));
  defs.appendChild(marker);
});
[["glow-amber", "#e5a542"], ["glow-green", "#52bd8b"], ["glow-red", "#e16b6b"], ["glow-blue", "#6e9ed6"]].forEach(([id, color]) => {
  const filter = svgEl("filter", { id, x: "-40%", y: "-40%", width: "180%", height: "180%" });
  filter.appendChild(svgEl("feGaussianBlur", { stdDeviation: "3.2", result: "blur" }));
  const merge = svgEl("feMerge");
  merge.appendChild(svgEl("feMergeNode", { in: "blur" }));
  merge.appendChild(svgEl("feMergeNode", { in: "SourceGraphic" }));
  filter.appendChild(merge);
  defs.appendChild(filter);
});
svg.appendChild(defs);

// ---------- Lanes ----------
function wrapLaneTitle(text) {
  const words = String(text || "").split(" ");
  const lines = [];
  let line = "";
  for (const word of words) {
    const candidate = line ? `${line} ${word}` : word;
    if (candidate.length > 20 && line) {
      lines.push(line);
      line = word;
    } else {
      line = candidate;
    }
  }
  if (line) lines.push(line);
  return lines.slice(0, 2);
}
const lanesG = svgEl("g", { id: "lanes" });
DATA.lanes.forEach(lane => {
  lanesG.appendChild(svgEl("rect", {
    x: 14, y: lane.top, width: 1412, height: lane.height, rx: 12, class: "lane-band"
  }));
  lanesG.appendChild(svgEl("line", {
    x1: 172, y1: lane.top + 18, x2: 172, y2: lane.top + lane.height - 18, class: "lane-sep"
  }));
  lanesG.appendChild(svgEl("text", { x: 34, y: lane.top + 38, class: "lane-code" }, lane.code));
  const titleLines = wrapLaneTitle(lane.title);
  titleLines.forEach((lineText, index) => {
    lanesG.appendChild(svgEl("text", {
      x: 34, y: lane.top + 62 + index * 12, class: "lane-title"
    }, lineText));
  });
  const subY = lane.top + 62 + titleLines.length * 12 + 5;
  lanesG.appendChild(svgEl("text", { x: 34, y: subY, class: "lane-sub" }, truncate(lane.sub, 28)));
});
svg.appendChild(lanesG);

// ---------- Edges ----------
const edgesG = svgEl("g", { id: "edges" });
DATA.edges.forEach(edge => {
  const g = svgEl("g", { class: "edge-group", "data-id": edge.id, tabindex: "0" });
  const hit = svgEl("path", { d: edge.d, class: "edge-hit" });
  const path = svgEl("path", { d: edge.d, class: "edge-path state-idle", "marker-end": "url(#arrow-idle)" });
  const label = svgEl("text", { x: edge.lx, y: edge.ly, class: "edge-label state-idle", "text-anchor": "middle" }, truncate(edge.label, 32));
  const title = svgEl("title", {}, `${edge.label} · ${nodeById[edge.from] ? nodeById[edge.from].title : edge.from} → ${nodeById[edge.to] ? nodeById[edge.to].title : edge.to}`);
  g.appendChild(title);
  g.appendChild(hit);
  g.appendChild(path);
  g.appendChild(label);
  g.addEventListener("click", event => {
    event.stopPropagation();
    selectTarget("edge", edge.id, true);
  });
  g.addEventListener("keydown", event => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      selectTarget("edge", edge.id, true);
    }
  });
  edgesG.appendChild(g);
  edgeEls[edge.id] = { g, hit, path, label };
});
svg.appendChild(edgesG);

// ---------- Nodes ----------
const nodesG = svgEl("g", { id: "nodes" });
DATA.nodes.forEach(node => {
  const g = svgEl("g", {
    class: "node", "data-id": node.id, "data-state": "idle",
    transform: `translate(${node.x}, ${node.y})`, tabindex: "0", role: "button"
  });
  const tooltip = svgEl("title", {}, `${node.title} — ${node.badge} (${node.evidence.length} preuve(s))`);
  const respRing = svgEl("rect", { class: "resp-ring", x: -4, y: -4, width: node.w + 8, height: node.h + 8, rx: 13 });
  const card = svgEl("rect", { class: "node-card state-idle", x: 0, y: 0, width: node.w, height: node.h, rx: 10 });
  const selRing = svgEl("rect", { class: "sel-ring", x: -3, y: -3, width: node.w + 6, height: node.h + 6, rx: 12 });
  const dot = svgEl("circle", { class: "node-dot", cx: 17, cy: 21, r: 4.3, fill: TONE.idle });
  const titleText = svgEl("text", { x: 28, y: 25, class: "node-title" }, truncate(node.title, Math.floor((node.w - 58) / 6.8)));
  const evText = svgEl("text", { x: node.w - 11, y: 24, class: "node-ev", "text-anchor": "end" }, `${node.evidence.length} ev`);
  const badgeDot = svgEl("rect", { class: "node-badge-dot", x: 28, y: 38, width: 6, height: 6, fill: TONE.idle });
  const badgeText = svgEl("text", { x: 39, y: 44, class: "node-badge", fill: TONE.idle }, "");
  const detailText = svgEl("text", { x: 28, y: 65, class: "node-detail" }, "");

  g.appendChild(tooltip);
  g.appendChild(respRing);
  g.appendChild(card);
  g.appendChild(selRing);
  g.appendChild(dot);
  g.appendChild(titleText);
  g.appendChild(evText);
  g.appendChild(badgeDot);
  g.appendChild(badgeText);
  g.appendChild(detailText);
  g.addEventListener("click", event => {
    event.stopPropagation();
    selectTarget("node", node.id, true);
  });
  g.addEventListener("keydown", event => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      selectTarget("node", node.id, true);
    }
  });
  nodesG.appendChild(g);
  nodeEls[node.id] = { g, card, respRing, selRing, dot, titleText, evText, badgeDot, badgeText, detailText };
});
svg.appendChild(nodesG);

// ---------- State application ----------
function stateUpdates(id) {
  const merged = {};
  for (let i = 0; i < cursor && i < DATA.events.length; i++) {
    const update = DATA.events[i].updates && DATA.events[i].updates[id];
    if (update) Object.assign(merged, update);
  }
  return merged;
}

function nodeDisplayState(node, cur, update) {
  if (!node.evidence || !node.evidence.length) return "idle";
  const act = activation[node.id];
  if (act === undefined || cur <= act) return "idle";
  if (node.responsible) {
    const at = node.responsibleAt === null || node.responsibleAt === undefined ? act : node.responsibleAt;
    if (cur > at) return "responsible";
  }
  if (update && update.state) return update.state;
  return node.state && node.state !== "idle" ? node.state : "active";
}

function edgeDisplayState(edge, cur, update) {
  if (!edge.evidence || !edge.evidence.length) return "idle";
  const act = activation[edge.id];
  if (act === undefined || cur <= act) return "idle";
  if (update && update.state) return update.state;
  return edge.state && edge.state !== "idle" ? edge.state : "active";
}

function glowFor(st) {
  if (st === "active" || st === "warn") return "url(#glow-amber)";
  if (st === "ok") return "url(#glow-green)";
  if (st === "bad" || st === "responsible") return "url(#glow-red)";
  return null;
}

function applyCursor(options = {}) {
  const flash = options.flash !== false;
  const lastEvent = cursor > 0 ? DATA.events[cursor - 1] : null;
  const flashTargets = new Set();
  if (flash && lastEvent) lastEvent.targets.forEach(t => flashTargets.add(t));

  DATA.nodes.forEach(node => {
    const els = nodeEls[node.id];
    const up = stateUpdates(node.id);
    const st = nodeDisplayState(node, cursor, up);
    els.g.setAttribute("data-state", st);
    els.card.setAttribute("class", `node-card state-${st}`);
    els.dot.setAttribute("fill", TONE[st] || TONE.idle);
    const filter = glowFor(st);
    if (filter && st !== "idle") els.card.setAttribute("filter", filter);
    else els.card.removeAttribute("filter");

    const badgeTone = st === "responsible" ? "bad" : (st === "idle" ? "idle" : (up.badgeTone || node.badgeTone || st));
    els.badgeDot.setAttribute("fill", TONE[badgeTone] || TONE.idle);
    els.badgeText.setAttribute("fill", TONE[badgeTone] || TONE.idle);
    els.badgeText.textContent = truncate(
      st === "responsible" ? (node.responsibleBadge || "RESPONSABLE") : (st === "idle" ? "SANS PREUVE" : (up.badge || node.badge)),
      node.w > 260 ? 34 : 28
    );
    els.detailText.textContent = truncate(
      st === "idle" ? (node.idleDetail || "aucune preuve persistée") : (up.detail || node.detail || ""),
      node.w > 260 ? 46 : 36
    );
    els.evText.textContent = `${node.evidence.length} ev`;
    if (flash && flashTargets.has(node.id)) {
      els.g.classList.remove("lit");
      void els.g.offsetWidth;
      els.g.classList.add("lit");
      setTimeout(() => els.g.classList.remove("lit"), 600);
    }
  });

  DATA.edges.forEach(edge => {
    const els = edgeEls[edge.id];
    const up = stateUpdates(edge.id);
    const st = edgeDisplayState(edge, cursor, up);
    els.path.setAttribute("class", `edge-path state-${st}`);
    els.path.setAttribute("marker-end", `url(#arrow-${st === "responsible" ? "bad" : st})`);
    els.label.setAttribute("class", `edge-label state-${st}`);
    if (flash && flashTargets.has(edge.id)) {
      els.g.classList.remove("lit");
      void els.g.offsetWidth;
      els.g.classList.add("lit");
      setTimeout(() => els.g.classList.remove("lit"), 600);
    }
  });

  if (selected) {
    const selectedItem = selected.kind === "node"
      ? nodeById[selected.id]
      : (selected.kind === "edge" ? edgeById[selected.id] : storyById[selected.id]);
    const badgeEl = document.getElementById("selBadge");
    if (selectedItem && badgeEl) {
      const [stateText, stateTone] = stateLabelFor(selected.kind, selectedItem);
      badgeEl.textContent = stateText;
      badgeEl.className = `pill tone-${stateTone}`;
    }
  }

  // Stream chronology highlight
  document.querySelectorAll(".stream-item").forEach((item, index) => {
    item.classList.toggle("done", index < cursor);
    item.classList.toggle("current", cursor > 0 && index === cursor - 1);
  });
}

function escapeHtml(text) {
  return String(text ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

// ---------- Attack story ----------
function buildStory() {
  const flow = document.getElementById("storyFlow");
  flow.replaceChildren();
  if (!DATA.story || !DATA.story.stages) return;
  const verdict = document.getElementById("storyVerdict");
  if (verdict) {
    verdict.textContent = DATA.story.verdictBadge || "—";
    verdict.className = `pill tone-${DATA.story.verdictTone || "idle"}`;
  }
  DATA.story.stages.forEach(stage => {
    const state = stage.state || "idle";
    const card = el("button", "story-step");
    card.type = "button";
    card.dataset.id = stage.id;
    card.dataset.state = state;
    card.setAttribute("role", "listitem");
    const top = el("div", "story-top");
    top.appendChild(el("span", "story-code", stage.code));
    top.appendChild(el("span", "story-title", stage.title));
    card.appendChild(top);
    card.appendChild(el("span", `pill tone-${state} story-pill`, stage.badge || "SANS PREUVE"));
    card.appendChild(el("div", "story-summary", stage.summary || ""));
    const foot = el("div", "story-foot");
    foot.appendChild(el("span", "", `ÉTAPE ${stage.code}/06`));
    foot.appendChild(el("span", "story-open", "JUSTIFIER →"));
    card.appendChild(foot);
    card.addEventListener("click", () => selectTarget("stage", stage.id, true));
    flow.appendChild(card);
    storyEls[stage.id] = card;
  });
}

function clearStoryFocus() {
  document.querySelectorAll(".story-step.selected").forEach(node => node.classList.remove("selected"));
  document.querySelectorAll(".node.story-focus").forEach(node => node.classList.remove("story-focus"));
  document.querySelectorAll(".edge-group.story-focus").forEach(node => node.classList.remove("story-focus"));
}

function focusStory(stage) {
  clearStoryFocus();
  if (!stage) return;
  if (storyEls[stage.id]) storyEls[stage.id].classList.add("selected");
  (stage.targets || []).forEach(id => {
    if (nodeEls[id]) nodeEls[id].g.classList.add("story-focus");
    if (edgeEls[id]) edgeEls[id].g.classList.add("story-focus");
  });
}

// ---------- Evidence panel ----------
function stateLabelFor(kind, item) {
  if (!item) return ["—", "idle"];
  if (kind === "stage") {
    return [item.badge || "SANS PREUVE", item.state || "idle"];
  }
  if (!item.evidence || !item.evidence.length) return ["SANS PREUVE", "idle"];
  const up = stateUpdates(item.id);
  if (kind === "node") {
    const st = nodeDisplayState(item, cursor, up);
    if (st === "idle") return ["SANS PREUVE", "idle"];
    if (st === "responsible") {
      return [item.responsibleBadge || "RESPONSABLE", "bad"];
    }
    return [up.badge || item.badge, up.badgeTone || item.badgeTone || st];
  }
  const st = edgeDisplayState(item, cursor, up);
  if (st === "idle") return ["SANS PREUVE", "idle"];
  return [item.label, st];
}

function selectTarget(kind, id, userAction = false) {
  if (userAction && kind === "stage") {
    stopPlayback();
    cursor = DATA.events.length;
    applyCursor({ flash: false });
  } else if (userAction) {
    pausePlayback();
  }
  selected = { kind, id };
  document.querySelectorAll(".node.selected").forEach(el => el.classList.remove("selected"));
  document.querySelectorAll(".edge-group.selected").forEach(el => el.classList.remove("selected"));
  clearStoryFocus();
  if (kind === "node" && nodeEls[id]) nodeEls[id].g.classList.add("selected");
  if (kind === "edge" && edgeEls[id]) edgeEls[id].g.classList.add("selected");
  if (kind === "stage") focusStory(storyById[id]);
  renderEvidence(kind, id);
}

function renderEvidence(kind, id) {
  const titleEl = document.getElementById("selTitle");
  const metaEl = document.getElementById("selMeta");
  const badgeEl = document.getElementById("selBadge");
  const listEl = document.getElementById("evidenceList");
  listEl.replaceChildren();

  const item = kind === "node"
    ? nodeById[id]
    : (kind === "edge" ? edgeById[id] : storyById[id]);
  if (!item) {
    titleEl.textContent = "SÉLECTION";
    metaEl.textContent = DATA.missionId ? "Cliquer une étape, un nœud ou une flèche pour afficher sa preuve" : "Aucune mission sélectionnée dans la barre latérale";
    badgeEl.textContent = "—";
    badgeEl.className = "pill tone-idle";
    listEl.appendChild(el("div", "empty-ev", DATA.missionId
      ? "Clique une étape du récit, un nœud ou une flèche pour afficher sa justification et ses preuves persistées."
      : "Sélectionne une mission dans la barre latérale : les nœuds sans preuve restent grisés."));
    return;
  }
  if (kind === "stage") {
    renderStageEvidence(item, listEl, titleEl, metaEl, badgeEl);
    return;
  }

  let title, meta;
  if (kind === "node") {
    title = item.title;
    meta = `NŒUD · COULOIR ${String(item.lane).padStart(2, "0")} · ${item.x}, ${item.y} · ${item.evidence.length} preuve(s)`;
  } else {
    const from = nodeById[item.from];
    const to = nodeById[item.to];
    title = `${from ? from.title : item.from} → ${to ? to.title : item.to}`;
    meta = `FLÈCHE · ${from && to && from.lane !== to.lane ? "LIAISON INTER-COULOIRS" : "COULOIR " + String((from || {}).lane || "").padStart(2, "0")} · ${item.evidence.length} preuve(s)`;
  }
  titleEl.textContent = title;
  metaEl.textContent = meta;
  const [stateText, stateTone] = stateLabelFor(kind, item);
  badgeEl.textContent = stateText;
  badgeEl.className = `pill tone-${stateTone}`;

  const evidence = (item.evidence || []).slice().sort((a, b) => {
    const at = a.ts === null || a.ts === undefined ? Number.MAX_SAFE_INTEGER : a.ts;
    const bt = b.ts === null || b.ts === undefined ? Number.MAX_SAFE_INTEGER : b.ts;
    return at - bt;
  });

  if (!evidence.length) {
    listEl.appendChild(el("div", "empty-ev",
      "Aucune preuve persistée pour cet élément dans cette mission. " +
      "Nœud/flèche grisé, jamais animé pour décorer."));
    return;
  }

  evidence.forEach(ev => {
    const card = el("div", "ev-card");
    const head = el("div", "ev-head");
    head.appendChild(el("span", "ev-kind", ev.kind || "evidence"));
    head.appendChild(el("span", "", fmtTime(ev.ts, true)));
    card.appendChild(head);
    card.appendChild(el("div", "ev-title", ev.title || ""));
    if (ev.detail) card.appendChild(el("div", "ev-detail", ev.detail));
    if (ev.fields && ev.fields.length) {
      const dl = el("dl", "ev-fields");
      ev.fields.forEach(([label, value]) => {
        dl.appendChild(el("dt", "", label));
        dl.appendChild(el("dd", "", value));
      });
      card.appendChild(dl);
    }
    if (ev.raw && Object.keys(ev.raw).length) {
      const details = el("details", "raw");
      details.appendChild(el("summary", "", "JSON BRUT"));
      details.appendChild(el("pre", "", JSON.stringify(ev.raw, null, 2)));
      card.appendChild(details);
    }
    listEl.appendChild(card);
  });
}

function renderStageEvidence(stage, listEl, titleEl, metaEl, badgeEl) {
  titleEl.textContent = `${stage.code} · ${stage.title}`;
  metaEl.textContent = `ÉTAPE ${stage.code}/06 · ${stage.subtitle || ""}`;
  badgeEl.textContent = stage.badge || "SANS PREUVE";
  badgeEl.className = `pill tone-${stage.state || "idle"}`;

  const blocks = [
    ["CE QUI S'EST PASSÉ", stage.fact || "Aucune preuve persistée pour cette étape."],
    ["JUSTIFICATION TECHNIQUE", stage.justification || "Aucune justification persistée."],
  ];
  if (stage.outcome) blocks.push(["IMPACT / CONCLUSION ANALYSTE", stage.outcome]);
  blocks.forEach(([label, text]) => {
    const block = el("div", "story-detail-block");
    block.appendChild(el("div", "story-detail-label", label));
    block.appendChild(el("div", "story-detail-text", text));
    listEl.appendChild(block);
  });

  if (stage.fields && stage.fields.length) {
    const card = el("div", "ev-card");
    card.appendChild(el("div", "ev-title", "ÉLÉMENTS DE PREUVE"));
    const dl = el("dl", "ev-fields");
    stage.fields.forEach(([label, value]) => {
      dl.appendChild(el("dt", "", label));
      dl.appendChild(el("dd", "", value));
    });
    card.appendChild(dl);
    listEl.appendChild(card);
  }

  if (stage.targets && stage.targets.length) {
    const box = el("div", "story-targets");
    box.appendChild(el("div", "story-target-label", "PREUVES LIÉES — OUVRIR LA SOURCE"));
    const row = el("div", "story-target-row");
    stage.targets.forEach(id => {
      const isNode = !!nodeById[id];
      const target = isNode ? nodeById[id] : edgeById[id];
      if (!target) return;
      const label = isNode ? target.title : target.label;
      const button = el("button", "story-target-btn", label);
      button.type = "button";
      button.addEventListener("click", () => selectTarget(isNode ? "node" : "edge", id, false));
      row.appendChild(button);
    });
    box.appendChild(row);
    listEl.appendChild(box);
  }
}

// ---------- Stream ----------
function buildStream() {
  const stream = document.getElementById("stream");
  stream.replaceChildren();
  if (!DATA.events.length) {
    stream.appendChild(el("div", "empty-ev", "Sélectionne une mission avec preuves persistées."));
    return;
  }
  DATA.events.forEach((ev, index) => {
    const item = el("button", "stream-item");
    item.type = "button";
    item.appendChild(el("span", "s-time", fmtTime(ev.ts, true)));
    item.appendChild(el("span", `s-kind tone-${ev.tone || "info"}`, ev.kind));
    const main = el("span", "");
    main.appendChild(el("div", "s-title", ev.title));
    if (ev.detail) main.appendChild(el("div", "s-detail", ev.detail));
    const tags = el("div", "s-targets");
    ev.targets.slice(0, 5).forEach(id => {
      const target = nodeById[id] || edgeById[id];
      const name = target ? (target.title || target.label) : id;
      tags.appendChild(el("span", "s-tag", truncate(name, 24)));
    });
    main.appendChild(tags);
    item.appendChild(main);
    item.addEventListener("click", () => {
      stopPlayback();
      cursor = DATA.events.length;
      applyCursor({ flash: false });
      const target = ev.targets.find(id => nodeById[id] || edgeById[id]);
      if (target) selectTarget(nodeById[target] ? "node" : "edge", target, false);
    });
    stream.appendChild(item);
  });
}

// ---------- Playback ----------
function intervalMs() {
  return 650;
}

function scheduleNext() {
  clearTimeout(timer);
  if (!playing) return;
  timer = setTimeout(stepPlayback, intervalMs());
}

function stepPlayback() {
  if (!playing) return;
  if (cursor < DATA.events.length) {
    cursor += 1;
    applyCursor({ flash: true });
    if (cursor < DATA.events.length) scheduleNext();
    else stopPlayback();
  } else {
    stopPlayback();
  }
}

function startPlayback() {
  if (!DATA.events.length) return;
  if (cursor >= DATA.events.length) {
    cursor = 0;
    applyCursor({ flash: false });
  }
  playing = true;
  applyCursor({ flash: false });
  scheduleNext();
}

function stopPlayback() {
  playing = false;
  clearTimeout(timer);
  timer = null;
  applyCursor({ flash: false });
}

function pausePlayback() {
  if (!playing) return;
  stopPlayback();
}

// ---------- Init ----------
function init() {
  document.getElementById("hudMission").textContent = DATA.missionId || "AUCUNE MISSION";
  document.getElementById("hudMode").textContent = `${DATA.mode} · ${DATA.scenario}`;
  document.getElementById("hudEvidence").textContent = String(DATA.evidenceCount);
  document.getElementById("hudWindow").textContent = DATA.windowStart !== null && DATA.windowStart !== undefined
    ? `${fmtTime(DATA.windowStart)} → ${fmtTime(DATA.windowEnd)} · ${fmtDuration(DATA.windowStart, DATA.windowEnd)}`
    : "—";
  const chainPill = document.getElementById("hudChain");
  chainPill.textContent = DATA.chainBadge;
  chainPill.className = `pill tone-${DATA.chainTone}`;

  buildStory();
  buildStream();
  cursor = 0;
  applyCursor({ flash: false });

  // Default selection: decisive story stage, otherwise the first evidence node.
  const primaryStage = DATA.story && DATA.story.primary ? storyById[DATA.story.primary] : null;
  if (primaryStage) {
    selectTarget("stage", primaryStage.id, false);
  } else {
    let defaultTarget = DATA.nodes.find(n => n.responsible) || DATA.nodes.find(n => n.evidence && n.evidence.length);
    if (!defaultTarget && DATA.missionId) defaultTarget = DATA.nodes.find(n => n.id === "m1");
    if (defaultTarget) selectTarget("node", defaultTarget.id, false);
    else selectTarget(null, null, false);
  }

  if (DATA.autoplay && DATA.events.length) {
    setTimeout(() => { if (!playing && cursor === 0) startPlayback(); }, 650);
  }
}

init();
</script>
</body>
</html>
"""
