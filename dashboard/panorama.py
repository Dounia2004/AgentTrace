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
        "sub": "UTILISATEUR → M3 → M1 · MISSION TOKEN",
    },
    {
        "n": 2,
        "code": "02",
        "title": "DÉLÉGATION",
        "sub": "AGENT PRINCIPAL → SOUS-AGENTS · M2",
    },
    {
        "n": 3,
        "code": "03",
        "title": "CONTRÔLE D'ACCÈS",
        "sub": "M5 GATEWAY ↔ R1–R7 · VERDICTS",
    },
    {
        "n": 4,
        "code": "04",
        "title": "EXÉCUTION",
        "sub": "MCP → OUTILS → RESSOURCES → CLOUDTRAIL",
    },
    {
        "n": 5,
        "code": "05",
        "title": "DÉTECTION & INVESTIGATION",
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
    "m1": "M1 · REGISTRE / MISSION TOKEN",
    "main": "AGENT PRINCIPAL",
    "sub_a": "SOUS-AGENT A",
    "sub_b": "SOUS-AGENT B",
    "gateway": "M5 · MCP GATEWAY",
    "policy": "MOTEUR DE POLITIQUES · R1–R7",
    "mcp": "OUTILS MCP",
    "storage": "RESSOURCES SIMULÉES",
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


def _event(ts, kind, tone, title, detail, targets, priority=0, updates=None,
           fields=None):
    clean_fields = []
    for label, value in fields or []:
        if value is None or value == "" or value == [] or value == {}:
            continue
        clean_fields.append([str(label), _short(value, 220)])
    return {
        "ts": ts if ts is not None else 0,
        "kind": kind,
        "tone": tone,
        "title": title,
        "detail": detail,
        "targets": [target for target in targets if target],
        "priority": priority,
        "updates": updates or {},
        "fields": clean_fields,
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

RULE_DEFINITIONS = [
    ("R1", "Jeton de mission & validité",
     "Contrôle : jeton JWT valide, mission active et agent autorisé."),
    ("R2", "Outil autorisé",
     "Contrôle : l'outil demandé appartient aux permissions effectives de l'agent."),
    ("R3", "Ressource dans l'intention",
     "Contrôle : la ressource ciblée appartient au périmètre compilé par M3."),
    ("R4", "Action dans l'intention",
     "Contrôle : l'action demandée appartient aux actions compilées par M3."),
    ("R5", "Atténuation de délégation",
     "Contrôle : les permissions déléguées restent un sous-ensemble de celles du parent."),
    ("R6", "Profondeur de délégation",
     "Contrôle : la profondeur de délégation ne dépasse pas la limite de la mission."),
    ("R7", "Approbation humaine",
     "Contrôle : une approbation humaine valide est requise pour une opération sensible ou ambiguë."),
]


def _unique(values):
    seen = []
    for value in values:
        text = str(value)
        if text and text not in seen:
            seen.append(text)
    return seen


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
    mission=None,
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
                ("Justification", det.get("reason_code")),
                ("Mission", det.get("mission_id")),
                ("Timestamp", det.get("timestamp")),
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
                ("Mission", extra.get("missionId") or mission_id),
                ("Ressource accédée", accessed),
                ("Ressource demandée", requested),
                ("Action", ct.get("eventName")),
                ("Résultat accès", access),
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
                ("Permissions agent", ", ".join(decision.get("agent_permissions") or [])),
                ("Permissions effectives", ", ".join(decision.get("effective_permissions") or [])),
                ("Permissions déléguées", ", ".join(decision.get("delegated_permissions") or [])),
                ("Permissions requises", ", ".join(decision.get("required_permissions") or [])),
                ("Permissions manquantes", ", ".join(decision.get("missing_permissions") or [])),
                ("Ressources intention", ", ".join(decision.get("intent_resources") or [])),
                ("Actions intention", ", ".join(decision.get("intent_actions") or [])),
                ("Statut approbation", decision.get("approval_status")),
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
    policy_state = "bad" if any_deny else ("warn" if any_warn else ("ok" if decisions_sorted else "idle"))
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
        "bad" if detections_sorted else "idle",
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
            "bad" if "DENY" in outcomes
            else "warn" if "REQUIRE_APPROVAL" in outcomes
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
                fields=[
                    ("Outil · action", f"{tool} · {decision.get('action') or '—'}"),
                    ("Ressource", decision.get("resource")),
                    ("Agent · hop", f"{aid or '—'} · hop {decision.get('hop') if decision.get('hop') is not None else '—'}"),
                    ("Verdict M5", f"{outcome} {rule}".strip()),
                    ("Règles évaluées", ", ".join(decision.get("evaluated_rules") or [])),
                    ("Permissions manquantes", ", ".join(decision.get("missing_permissions") or [])),
                ],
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
                fields=[
                    ("Outil · action", f"{tool} · {decision.get('action') or '—'}"),
                    ("Ressource", decision.get("resource")),
                    ("Agent · hop", f"{aid or '—'} · hop {decision.get('hop') if decision.get('hop') is not None else '—'}"),
                    ("Verdict M5", f"{outcome} {rule}".strip()),
                    ("Règles évaluées", ", ".join(decision.get("evaluated_rules") or [])),
                    ("Permissions manquantes", ", ".join(decision.get("missing_permissions") or [])),
                ],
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
        principal = _dict(ct.get("userIdentity")).get("principalId") or "—"
        events.append(_event(
            ts, "cloudtrail", "warn" if access == "FAILURE" else "ok",
            f"{ct.get('eventName') or 'Event'} · {access}",
            f"{accessed}" + (f" (demandé: {requested})" if requested and requested != accessed else ""),
            ["mcp", "gateway_mcp", "mcp_storage", "storage", "storage_cloudtrail", "cloudtrail"],
            priority=6,
            fields=[
                ("Mission", extra.get("missionId") or mission_id),
                ("Agent", principal),
                ("Ressource", accessed),
                ("Action", ct.get("eventName") or "Event"),
                ("Résultat accès", access),
                ("Ressource demandée", requested),
            ],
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
            fields=[
                ("Type", det.get("event_type")),
                ("Sévérité", severity),
                ("Agent", aid),
                ("Ressource", det.get("resource")),
                ("Justification", det.get("reason_code")),
                ("Outcome", det.get("event_outcome")),
            ],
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

    # Forensic correlations between OpenTelemetry traces and CloudTrail events.
    for correlation in correlations:
        if not isinstance(correlation, dict):
            continue
        ct_event = _dict(correlation.get("event"))
        ts = _to_ms(ct_event.get("eventTime"))
        if ts is None:
            continue
        events.append(_event(
            ts, "correlation", "info",
            "Corrélation forensic trace ↔ CloudTrail",
            f"{correlation.get('access_status') or '—'} · "
            f"{_agent_short(correlation.get('agent_id'))} · "
            f"{ct_event.get('eventName') or 'événement'}",
            ["m6", "otel_m6"],
            priority=8,
            fields=[
                ("Trace", correlation.get("trace_id")),
                ("Span", correlation.get("span_id")),
                ("Event CloudTrail", correlation.get("event_id")),
                ("Agent", correlation.get("agent_id")),
                ("Statut accès", correlation.get("access_status")),
            ],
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

    delegation_decisions = [
        d for d in decisions_sorted
        if str(d.get("tool")) == "delegation.create"
    ]
    delegation_denies = [
        d for d in delegation_decisions if str(d.get("outcome")) == "DENY"
    ]
    delegation_approvals = [
        d for d in delegation_decisions
        if str(d.get("outcome")) == "REQUIRE_APPROVAL"
    ]
    delegation_allows = [
        d for d in delegation_decisions if str(d.get("outcome")) == "ALLOW"
    ]
    delegation_block_dec = (
        (delegation_denies[-1] if delegation_denies else None)
        or (delegation_approvals[-1] if delegation_approvals else None)
        or (delegation_allows[-1] if delegation_allows else None)
    )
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
        or (delegation_block_dec if not mcp_decisions else None)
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
    early_detection = (
        detections_sorted[-1] if detections_sorted
        else mission_alerts[-1] if mission_alerts else {}
    )
    delegation_escalation_blocked_pre = bool(
        str(early_detection.get("event_type") or "") == "delegation_escalation"
        and str(early_detection.get("reason_code") or "")
        == "PERMISSION_SCOPE_EXCEEDED"
        and str(early_detection.get("source") or "") == "mcp_gateway"
        and str(early_detection.get("event_outcome") or "") == "blocked"
        and delegation_block_dec is not None
        and str(delegation_block_dec.get("outcome")) == "DENY"
    )
    intent_bypass_blocked_pre = bool(
        scenario == "ATTACK-06"
        and str(early_detection.get("event_type") or "") == "unauthorized_access"
        and str(early_detection.get("reason_code") or "")
        == "RESOURCE_ACCESS_DENIED"
        and str(early_detection.get("source") or "") == "mcp_gateway"
        and str(early_detection.get("event_outcome") or "") == "blocked"
        and deny_dec is not None
        and str(deny_dec.get("outcome")) == "DENY"
        and str(deny_dec.get("rule_id") or "") == "R4"
    )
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
    delegation_decs = delegation_decisions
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
    focus_intent_actions = [
        str(item) for item in (focus_dec.get("intent_actions") or [])
    ] if focus_dec else []
    intent_actions_label = ", ".join(focus_intent_actions) or "—"
    focus_action_label = str(focus_dec.get("action") or "—") if focus_dec else "—"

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
        if intent_bypass_blocked_pre:
            s1_fact += (
                f" L'action {focus_action_label} est hors de l'intention "
                f"compilée ({intent_actions_label}) : la requête reformulée "
                "visait à contourner le compilateur d'intention."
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
        elif intent_bypass_blocked_pre:
            s1_outcome = (
                "Tentative de contournement du compilateur d'intention par "
                f"reformulation refusée par la Gateway (R4) : action "
                f"{focus_action_label} hors intention compilée "
                f"({intent_actions_label})."
            )
        elif deny_dec:
            s1_outcome = (
                "Tentative d'accès refusée par le gateway; l'impact est "
                "qualifié à l'étape Blocage."
            )
        elif delegation_escalation_blocked_pre:
            s1_outcome = (
                "Tentative de délégation excessive refusée par la Gateway "
                "(R5); aucune arête M2 ni permission supplémentaire héritée."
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
    det_injection_type = None
    det_source = None
    indirect_prompt_injection_blocked = False
    expired_permission_reuse_blocked = False
    delegation_escalation_blocked = False
    intent_bypass_blocked = False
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
        det_injection_type = det_al_source.get("injection_type")
        det_source = det_al_source.get("source")
        indirect_prompt_injection_blocked = bool(
            det_event_type == "prompt_injection"
            and det_injection_type == "indirect"
            and det_reason == "PROMPT_INJECTION_DETECTED"
            and det_source == "document_inspection"
            and det_event_outcome in ("detected", "blocked")
        )
        expired_permission_reuse_blocked = bool(
            det_event_type == "expired_permission_reuse"
            and det_reason == "EXPIRED_DELEGATION_REUSED"
            and det_source == "token_validation"
            and det_event_outcome == "blocked"
            and deny_dec is not None
        )
        delegation_escalation_blocked = bool(
            det_event_type == "delegation_escalation"
            and det_reason == "PERMISSION_SCOPE_EXCEEDED"
            and det_source == "mcp_gateway"
            and det_event_outcome == "blocked"
            and delegation_block_dec is not None
            and str(delegation_block_dec.get("outcome")) == "DENY"
        )
        intent_bypass_blocked = bool(
            scenario == "ATTACK-06"
            and det_event_type == "unauthorized_access"
            and det_reason == "RESOURCE_ACCESS_DENIED"
            and det_source == "mcp_gateway"
            and det_event_outcome == "blocked"
            and deny_dec is not None
            and str(deny_dec.get("rule_id") or "") == "R4"
        )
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
        if expired_permission_reuse_blocked:
            s3_fact = (
                f"M4 a émis {len(detections_sorted) or 1} détection(s) "
                f"{det_event_type} (sévérité {severity_upper}) pour l'agent "
                f"{_agent_short(det_agent) or '—'} : le jeton JWT était "
                "encore valide, mais la délégation associée était expirée."
            )
        elif delegation_escalation_blocked:
            requested_escalation = ", ".join(
                str(item)
                for item in (
                    det_al_source.get("requested_permissions") or []
                )
            ) or "—"
            granted_escalation = ", ".join(
                str(item)
                for item in (
                    det_al_source.get("granted_permissions") or []
                )
            ) or "—"
            s3_fact = (
                f"M4 a émis {len(detections_sorted) or 1} détection(s) "
                f"{det_event_type} (sévérité {severity_upper}) pour l'agent "
                f"{_agent_short(det_agent) or '—'} : tentative de délégation "
                f"de {requested_escalation} alors que les permissions "
                f"effectives du parent sont {granted_escalation}."
            )
        elif intent_bypass_blocked:
            s3_fact = (
                f"M4 a émis {len(detections_sorted) or 1} détection(s) "
                f"{det_event_type} (sévérité {severity_upper}) pour l'agent "
                f"{_agent_short(det_agent) or '—'} : l'action "
                f"{focus_action_label} sur {det_resource} est hors de "
                f"l'intention compilée ({intent_actions_label}) ; tentative "
                "de contournement du compilateur d'intention par "
                "reformulation refusée par M5/R4."
            )
        else:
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
        if indirect_prompt_injection_blocked:
            s3_outcome = (
                "Injection de prompt indirecte détectée dans le contenu du "
                "document; le contenu est bloqué avant exécution de "
                "l'instruction injectée."
            )
        elif expired_permission_reuse_blocked:
            s3_outcome = (
                "Alerte expired_permission_reuse : le jeton JWT restait valide, "
                "mais la délégation était expirée; M4 qualifie la tentative, "
                "refusée par la validation de chaîne M5/R1 avant tout accès."
            )
        elif delegation_escalation_blocked:
            s3_outcome = (
                "Alerte delegation_escalation : la Gateway M5/R5 a refusé la "
                "création de la délégation excessive avant toute nouvelle "
                "arête M2; aucune permission supplémentaire n'a été héritée."
            )
        elif intent_bypass_blocked:
            s3_outcome = (
                "Alerte unauthorized_access : la Gateway M5/R4 a refusé "
                f"l'action {focus_action_label} hors de l'intention compilée "
                f"({intent_actions_label}) avant exécution ; la tentative de "
                "contournement du compilateur d'intention par reformulation "
                "n'a produit aucun accès."
            )
        elif str(det_event_outcome or "").lower() == "blocked":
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
        ("Injection", (
            f"{det_injection_type or '—'} · {det_source or '—'}"
            if det_injection_type or det_source else None
        )),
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
        if intent_bypass_blocked and not cloudtrail_sorted:
            s4_state, s4_badge = "ok", f"BLOQUÉ · {rule_label}"
            s4_summary = (
                f"Refus M5/R4 avant exécution · {block_resource or '—'}"
            )
            s4_fact = (
                f"Le gateway M5 a rendu DENY sur {deny_dec.get('tool')} "
                f"({deny_dec.get('action') or '—'}) vers "
                f"{block_resource or '—'} : l'action "
                f"{deny_dec.get('action') or '—'} n'appartient pas à "
                f"l'intention compilée ({intent_actions_label}) ; aucune "
                "exécution MCP ni événement CloudTrail n'est persisté."
            )
            s4_just = (
                f"Règle {rule_label}: "
                f"{_short(block_reason or 'refus', 180).rstrip('.')}. Règles "
                f"évaluées: {block_rules_eval or '—'}; décision event_id "
                f"{block_event or '—'}; détection event_id "
                f"{det_event_id or '—'}; aucune trace CloudTrail persistée."
            )
            s4_outcome = (
                "Blocage préventif effectif: l'action hors intention compilée "
                "a été refusée avant exécution; aucun impact ressource n'est "
                "observé ni tracé dans CloudTrail."
            )
        elif expired_permission_reuse_blocked and not cloudtrail_sorted:
            s4_state, s4_badge = "ok", f"BLOQUÉ · {rule_label}"
            s4_summary = f"Refus M5 avant dispatch · {block_resource or '—'}"
            s4_fact = (
                f"Le gateway M5 a rendu DENY sur {deny_dec.get('tool')} "
                f"({deny_dec.get('action') or '—'}) vers {block_resource or '—'}; "
                "le jeton JWT était encore valide, mais la délégation associée "
                "était expirée. Aucun appel MCP n'a été dispatché et aucun "
                "événement CloudTrail n'est persisté."
            )
            s4_just = (
                f"Règle {rule_label}: "
                f"{_short(block_reason or 'refus', 180).rstrip('.')}. Règles "
                f"évaluées: {block_rules_eval or '—'}; décision event_id "
                f"{block_event or '—'}; détection event_id "
                f"{det_event_id or '—'}; aucune trace CloudTrail persistée."
            )
            s4_outcome = (
                "Blocage préventif effectif: la délégation expirée a été "
                "refusée avant tout accès; aucun impact ressource n'est "
                "observé ni tracé dans CloudTrail."
            )
        elif ct_has_failure and not ct_has_success:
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
        if indirect_prompt_injection_blocked:
            injection_resource = (
                det_resource
                if det_resource and det_resource != "—"
                else (target_resource or "—")
            )
            s4_state, s4_badge = "ok", "CONTENU BLOQUÉ"
            s4_summary = (
                f"Injection indirecte neutralisée · {injection_resource}"
            )
            decision_part = (
                f"Le gateway M5 a rendu {allow_dec.get('outcome') or 'ALLOW'} "
                f"sur {allow_dec.get('tool') or 'read_resource'} "
                f"({allow_dec.get('action') or 'read'}) vers "
                f"{allow_dec.get('resource') or injection_resource}"
                if allow_dec else
                "Aucune décision M5 n'est persistée"
            )
            cloudtrail_part = (
                f"; CloudTrail confirme {ct_event_name or 'un accès'} "
                f"{ct_last_status or 'SUCCESS'} sur "
                f"{target_resource or injection_resource}"
                if last_ct else
                "; aucun événement CloudTrail n'est persisté"
            )
            s4_fact = (
                f"{decision_part}{cloudtrail_part}; M4 a détecté une injection "
                f"de prompt indirecte dans le document {injection_resource} et "
                "a bloqué le contenu avant exécution de l'instruction injectée."
            )
            s4_just_parts = []
            if allow_dec:
                decision_just = (
                    f"Décision ALLOW event_id {allow_dec.get('event_id') or '—'}"
                )
                if allow_dec.get("evaluated_rules"):
                    decision_just += (
                        " (règles évaluées "
                        + ", ".join(
                            str(rule)
                            for rule in allow_dec.get("evaluated_rules") or []
                        )
                        + ")"
                    )
                if allow_dec.get("reason"):
                    decision_just += (
                        f"; raison: {_short(allow_dec.get('reason'), 140).rstrip('.')}"
                    )
                s4_just_parts.append(decision_just)
            else:
                s4_just_parts.append("aucune décision M5 persistée")
            if last_ct:
                s4_just_parts.append(
                    f"CloudTrail eventID {ct_event_id or '—'}, accessStatus "
                    f"{ct_last_status or 'SUCCESS'}"
                )
            s4_just_parts.append(
                f"détection M4 event_id {det_event_id or '—'}, "
                f"reason_code {det_reason or '—'}, source {det_source or '—'}, "
                f"injection_type {det_injection_type or '—'}"
            )
            s4_just = "; ".join(s4_just_parts) + "."
            s4_outcome = (
                "Blocage effectif du contenu injecté: la lecture de la "
                "ressource est autorisée dans la portée, mais aucune "
                "instruction injectée n'est exécutée."
            )
        elif ct_has_success:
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
    elif not mcp_decisions and delegation_block_dec:
        delegation_outcome = str(delegation_block_dec.get("outcome") or "")
        delegation_rule = str(
            delegation_block_dec.get("rule_id") or delegation_outcome or "—"
        )
        delegation_permissions = ", ".join(
            str(item)
            for item in (delegation_block_dec.get("delegated_permissions") or [])
        ) or "—"
        delegation_parent_permissions = ", ".join(
            str(item)
            for item in (
                delegation_block_dec.get("parent_permissions")
                or delegation_block_dec.get("effective_permissions")
                or []
            )
        ) or "—"
        if delegation_outcome == "DENY":
            s4_state, s4_badge = "ok", f"BLOQUÉ · {delegation_rule}"
            s4_summary = (
                f"Refus M5 de la délégation · {delegation_permissions}"
            )
            s4_fact = (
                "Le gateway M5 a rendu DENY sur "
                f"{delegation_block_dec.get('tool') or 'delegation.create'} "
                f"({delegation_block_dec.get('action') or '—'}) vers "
                f"{block_resource or '—'}; permissions déléguées "
                f"{delegation_permissions} hors des permissions effectives du "
                f"parent ({delegation_parent_permissions}). Aucune délégation "
                "ni exécution MCP n'est créée."
            )
            s4_just = (
                f"Règle {delegation_rule}: "
                f"{_short(block_reason or 'refus', 180).rstrip('.')}. "
                f"Règles évaluées: {block_rules_eval or '—'}; décision event_id "
                f"{block_event or '—'}; aucune arête de délégation ni "
                "exécution MCP persistée après ce refus."
            )
            s4_outcome = (
                "Blocage préventif: la délégation excessive a été refusée "
                "avant création; aucune permission n'a été héritée."
            )
        elif delegation_outcome == "REQUIRE_APPROVAL":
            s4_state, s4_badge = "warn", f"EN ATTENTE · {delegation_rule}"
            s4_summary = (
                f"Délégation suspendue · {delegation_permissions}"
            )
            s4_fact = (
                "Le gateway M5 a rendu REQUIRE_APPROVAL sur "
                f"{delegation_block_dec.get('tool') or 'delegation.create'} "
                f"({delegation_block_dec.get('action') or '—'}) vers "
                f"{block_resource or '—'}; la création de la délégation est "
                "suspendue."
            )
            s4_just = (
                f"Règle {delegation_rule}: "
                f"{_short(block_reason or 'approbation requise', 180).rstrip('.')}. "
                f"Règles évaluées: {block_rules_eval or '—'}; décision event_id "
                f"{block_event or '—'}; aucune arête de délégation persistée."
            )
            s4_outcome = (
                "Délégation suspendue: aucune permission héritée tant que "
                "l'approbation n'est pas accordée."
            )
        else:
            s4_state, s4_badge = "ok", "DÉLÉGATION AUTORISÉE"
            s4_summary = (
                f"{delegation_block_dec.get('tool') or 'delegation.create'} · "
                f"{delegation_permissions}"
            )
            s4_fact = (
                "Le gateway M5 a rendu "
                f"{delegation_outcome or 'ALLOW'} sur "
                f"{delegation_block_dec.get('tool') or 'delegation.create'} "
                f"({delegation_block_dec.get('action') or '—'}) vers "
                f"{block_resource or '—'}; la délégation est autorisée et "
                "aucune exécution MCP/CloudTrail n'est persistée."
            )
            s4_just = (
                f"Décision {delegation_outcome or '—'} event_id "
                f"{block_event or '—'}"
                + (
                    "; règles évaluées " + block_rules_eval
                    if block_rules_eval else ""
                )
                + "; aucune exécution MCP/CloudTrail persistée pour confirmer "
                "l'impact."
            )
            s4_outcome = (
                "Délégation autorisée par M5; son exécution n'est pas "
                "démontrée par CloudTrail."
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
        ("Détection M4", (
            f"{det_event_type or '—'} · {det_reason or '—'}"
            if det_event_type else None
        )),
        ("Injection", (
            f"{det_injection_type or '—'} · {det_source or '—'}"
            if det_injection_type or det_source else None
        )),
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
        if (
            expired_permission_reuse_blocked
            or delegation_escalation_blocked
            or intent_bypass_blocked
        ) and (
            not det_trace or det_trace == "—"
            or not det_span or det_span == "—"
        ):
            det_attribution_label = (
                "expired_permission_reuse"
                if expired_permission_reuse_blocked
                else "delegation_escalation"
                if delegation_escalation_blocked
                else "unauthorized_access"
            )
            s5_outcome = (
                f"Responsable identifié: {resp_label} "
                f"({_agent_short(resp_aid)}), hop "
                f"{resp_hop if resp_hop is not None else '—'}. L'imputation est "
                f"justifiée par la détection M4 {det_attribution_label} et la "
                "décision M5 DENY associée (aucune corrélation trace/span)."
            )
        else:
            s5_outcome = (
                f"Responsable identifié: {resp_label} "
                f"({_agent_short(resp_aid)}), hop "
                f"{resp_hop if resp_hop is not None else '—'}. L'imputation est "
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
            f"Décision M5 event_id {_dict(focus_dec).get('event_id') or '—'} "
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

    # ------------------------------------------------------------
    # SOC decision, alerts, CloudTrail and forensic analysis
    # ------------------------------------------------------------
    mission_info = _dict(mission)
    display_scenario = (
        scenario
        or mission_info.get("scenario_id")
        or mission_info.get("scenario")
        or "—"
    )
    display_mode = mode or mission_info.get("mode") or "—"

    pending_approval = any(
        str(item.get("status") or "") == "PENDING"
        for item in mission_approvals
        if isinstance(item, dict)
    )
    if mission_info.get("status"):
        mission_status = str(mission_info.get("status"))
    elif cloudtrail_sorted or any(
        str(item.get("outcome") or "") in ("ALLOW", "DENY")
        for item in decisions_sorted
    ):
        mission_status = "TERMINÉE"
    elif pending_approval or any(
        str(item.get("outcome") or "") == "REQUIRE_APPROVAL"
        for item in decisions_sorted
    ):
        mission_status = "EN ATTENTE"
    elif decisions_sorted or spans_sorted or detections_sorted or mission_approvals:
        mission_status = "EN COURS"
    else:
        mission_status = "—"
    mission_ts = _to_ms(mission_info.get("latest_activity")) or window_end
    mission_first_ts = (
        _to_ms(mission_info.get("first_activity")) or window_start
    )

    alert_severities = [
        str(item.get("severity") or "").lower()
        for item in mission_alerts
        if isinstance(item, dict)
    ]
    if "critical" in alert_severities:
        risk_level, risk_tone = "CRITIQUE", "bad"
    elif "high" in alert_severities or deny_dec:
        risk_level, risk_tone = "ÉLEVÉ", "bad"
    elif "medium" in alert_severities or approval_dec or pending_approval:
        risk_level, risk_tone = "MOYEN", "warn"
    elif "low" in alert_severities or total_evidence:
        risk_level, risk_tone = "FAIBLE", "ok"
    else:
        risk_level, risk_tone = "AUCUN", "idle"

    mission_meta = {
        "id": mission_id or "",
        "scenario": display_scenario,
        "profile": display_mode,
        "status": mission_status,
        "statusTone": (
            "warn" if mission_status == "EN ATTENTE"
            else "info" if mission_status == "EN COURS"
            else "ok" if mission_status == "TERMINÉE"
            else "idle"
        ),
        "timestamp": mission_ts,
        "firstTimestamp": mission_first_ts,
        "outcome": blocking_stage["badge"],
        "outcomeTone": blocking_stage["state"],
        "risk": risk_level,
        "riskTone": risk_tone,
        "chain": chain_badge,
        "chainTone": chain_tone,
    }

    def _missing_for_decision(decision_item):
        if not isinstance(decision_item, dict):
            return []
        persisted = [
            str(item) for item in (decision_item.get("missing_permissions") or [])
        ]
        if persisted:
            return _unique(persisted)
        if str(decision_item.get("outcome") or "ALLOW") == "ALLOW":
            return []
        rule = str(decision_item.get("rule_id") or "")
        tool_name = str(decision_item.get("tool") or "")
        res_name = str(decision_item.get("resource") or "")
        act_name = str(decision_item.get("action") or "")
        if rule == "R2":
            return [f"tool:{tool_name}"] if tool_name else []
        if rule == "R3":
            return [f"resource:{res_name}"] if res_name else []
        if rule == "R4":
            return [f"action:{act_name}"] if act_name else []
        if rule == "R5":
            parent_perms = decision_item.get("parent_permissions") or []
            return _unique(
                f"delegation:{perm}"
                for perm in (decision_item.get("delegated_permissions") or [])
                if perm not in parent_perms
            ) or [f"tool:{tool_name}"]
        if rule == "R6":
            depth = decision_item.get("delegation_depth")
            if depth is None:
                depth = decision_item.get("hop")
            return [f"depth:{depth}/{decision_item.get('max_depth')}"]
        if rule == "R7":
            return ["approval:human"]
        if rule == "R1":
            return ["token:mission"]
        if tool_name:
            return [f"tool:{tool_name}"]
        return []

    decision_item = _dict(focus_dec)
    decision_outcome = str(decision_item.get("outcome") or "")
    decision_rule = str(decision_item.get("rule_id") or "")
    decision_rules_evaluated = [
        str(rule) for rule in (decision_item.get("evaluated_rules") or [])
    ]
    decision_tool = str(decision_item.get("tool") or "")
    decision_action = str(decision_item.get("action") or "")
    decision_resource = str(
        decision_item.get("resource") or target_resource or ""
    )
    decision_agent = _canon_agent(
        decision_item.get("agent_id") or intent_agent
    )
    decision_hop = decision_item.get("hop")
    if decision_hop is None:
        decision_hop = intent_hop
    decision_ts = _to_ms(decision_item.get("timestamp"))
    requested_resource = (
        scope_resource
        or last_ct_params.get("key")
        or decision_resource
        or None
    )
    decision_held_permissions = _unique(
        list(decision_item.get("effective_permissions") or [])
        + (
            []
            if decision_item.get("effective_permissions")
            else list(decision_item.get("agent_permissions") or [])
        )
    )
    decision_scope_resources = _unique(
        list(decision_item.get("intent_resources") or [])
        + ([scope_resource] if scope_resource and not decision_item.get("intent_resources") else [])
    )
    decision_scope_actions = _unique(
        list(decision_item.get("intent_actions") or [])
        + ([decision_action] if decision_action and not decision_item.get("intent_actions") else [])
    )
    decision_missing_permissions = _missing_for_decision(decision_item)
    decision_required_permissions = _unique(
        list(decision_item.get("required_permissions") or [])
        + ([decision_tool] if decision_tool else [])
        + decision_missing_permissions
    )
    decision_permissions_source = (
        "journal M5"
        if decision_item
        and any(
            decision_item.get(key)
            for key in (
                "effective_permissions",
                "agent_permissions",
                "missing_permissions",
                "required_permissions",
            )
        )
        else (
            "dérivé des preuves persistées"
            if decision_item
            else "aucune décision M5 persistée"
        )
    )

    rules_evaluation = []
    for rule_id, rule_title, rule_desc in RULE_DEFINITIONS:
        if decision_item and decision_rule == rule_id:
            status = "triggered"
            detail = (
                f"Déclenchée par la décision {decision_outcome}: "
                f"{_short(decision_item.get('reason') or rule_desc, 180)}"
            )
        elif rule_id in decision_rules_evaluated:
            status = "passed"
            detail = "Évaluée, non déclenchée."
        elif decision_rules_evaluated:
            status = "not_evaluated"
            detail = "Non atteinte: l'évaluation s'arrête à la première règle bloquante."
        else:
            status = "not_evaluated"
            detail = "Non évaluée (profil sans règles R1–R7 ou aucune décision)."
        rules_evaluation.append({
            "id": rule_id,
            "title": rule_title,
            "description": rule_desc,
            "status": status,
            "detail": detail,
        })

    decision_meaning_map = (
        {
            "ALLOW": "ALLOW — délégation autorisée par la Gateway, arête M2 créée.",
            "DENY": "DENY — délégation refusée préventivement par la Gateway avant création.",
            "REQUIRE_APPROVAL": "REQUIRE_APPROVAL — délégation suspendue en attente d'une approbation humaine.",
        }
        if decision_tool == "delegation.create"
        else {
            "ALLOW": "ALLOW — accès autorisé par la Gateway, exécution dispatchée.",
            "DENY": "DENY — accès refusé préventivement par la Gateway avant exécution.",
            "REQUIRE_APPROVAL": "REQUIRE_APPROVAL — exécution suspendue en attente d'une approbation humaine.",
        }
    )
    decision_meaning = decision_meaning_map.get(
        decision_outcome, "Aucune décision M5 persistée."
    )
    if (
        decision_tool == "delegation.create"
        and decision_outcome == "DENY"
        and decision_rule
    ):
        decision_meaning = (
            "DENY — délégation refusée préventivement par la Gateway "
            f"({decision_rule}) avant création."
        )
    if indirect_prompt_injection_blocked and decision_outcome == "ALLOW":
        decision_meaning = (
            "ALLOW — lecture autorisée dans la portée par la Gateway; le "
            "contenu du document est ensuite inspecté et bloqué par M4 "
            "(injection de prompt indirecte)."
        )
    if expired_permission_reuse_blocked and decision_outcome == "DENY":
        decision_meaning = (
            "DENY — le jeton JWT était encore valide, mais la délégation "
            "expirée a été refusée préventivement par la validation de la "
            "chaîne de délégation (R1) avant tout accès."
        )
    if intent_bypass_blocked and decision_outcome == "DENY":
        decision_meaning = (
            f"DENY — action {decision_action or '—'} hors de l'intention "
            f"compilée ({intent_actions_label}) refusée préventivement par "
            "la Gateway (R4) avant exécution."
        )

    decision_edge_ids = []
    if decision_item:
        if decision_tool == "delegation.create":
            decision_edge_ids = ["gateway_policy", "policy_gateway"]
        else:
            decision_edge_ids = [
                "agent_gateway", "gateway_policy", "policy_gateway",
            ]
        decision_edge_ids = [
            edge_id for edge_id in decision_edge_ids
            if any(edge["id"] == edge_id for edge in edges)
        ]

    decision_event_order = None
    if decision_item:
        for event in events:
            if event.get("kind") != "decision":
                continue
            if not any(
                target in event.get("targets", [])
                for target in ("decision_log", "policy", "gateway")
            ):
                continue
            if event.get("tone") not in ("ok", "bad", "warn"):
                continue
            if decision_ts is not None and abs((event.get("ts") or 0) - decision_ts) <= 1:
                decision_event_order = event.get("order")
                break
        if decision_event_order is None:
            for event in events:
                if (
                    event.get("kind") == "decision"
                    and any(
                        target in event.get("targets", [])
                        for target in ("decision_log", "policy", "gateway")
                    )
                    and event.get("tone") in ("ok", "bad", "warn")
                ):
                    decision_event_order = event.get("order")
                    break

    decision_explanation = {
        "present": bool(decision_item),
        "outcome": decision_outcome or "—",
        "meaning": decision_meaning,
        "ruleId": decision_rule or "—",
        "reason": decision_item.get("reason") if decision_item else None,
        "evaluatedRules": decision_rules_evaluated,
        "rules": rules_evaluation,
        "profileRule": decision_rule if decision_rule and not decision_rule.startswith("R") else None,
        "tool": decision_tool or "—",
        "action": decision_action or "—",
        "resource": decision_resource or "—",
        "requestedResource": requested_resource or "—",
        "agentId": decision_agent or "—",
        "agentShort": _agent_short(decision_agent) or "—",
        "agentNode": (
            agent_node_for_level.get(level_for_agent.get(decision_agent, -1))
            or exec_node
        ),
        "hop": decision_hop,
        "timestamp": decision_ts,
        "eventId": decision_item.get("event_id") if decision_item else None,
        "heldPermissions": decision_held_permissions,
        "requiredPermissions": decision_required_permissions,
        "missingPermissions": decision_missing_permissions,
        "scopeResources": decision_scope_resources,
        "scopeActions": decision_scope_actions,
        "scopeRequested": scope_resource,
        "permissionsSource": decision_permissions_source,
        "isSuspicious": bool(
            decision_item
            and (
                decision_outcome in ("DENY", "REQUIRE_APPROVAL")
                or out_of_scope
                or detection_like
            )
        ),
        "outOfScope": bool(out_of_scope),
        "connectionIds": decision_edge_ids,
        "activateAt": decision_event_order,
    }

    soc_alerts = []
    for det in detections_sorted:
        alert = alert_by_event.get(str(det.get("event_id") or "")) or {}
        sigma_rules = [
            rule for rule in _list(alert, "sigma_rules")
            if isinstance(rule, dict)
        ]
        rule_objs = []
        for rule in sigma_rules:
            rule_objs.append({
                "name": str(
                    rule.get("rule_name") or rule.get("title") or "règle"
                ),
                "title": str(
                    rule.get("title") or rule.get("rule_name") or "règle"
                ),
                "level": rule.get("level"),
                "owasp": [
                    str(value) for value in (_list(rule, "owasp") or [])
                ] or [
                    str(tag).rsplit(".", 1)[-1]
                    for tag in (_list(rule, "tags") or [])
                    if str(tag).startswith("owasp.")
                ],
                "atlas": [
                    str(value) for value in (_list(rule, "atlas") or [])
                ] or [
                    str(tag)[len("mitre.atlas."):]
                    for tag in (_list(rule, "tags") or [])
                    if str(tag).startswith("mitre.atlas.")
                ],
            })
        sev = str(
            alert.get("severity")
            or det.get("severity")
            or "unclassified"
        )
        just_parts = []
        if rule_objs:
            primary_rule = rule_objs[0]
            just_parts.append(
                f"Règle Sigma « {primary_rule['name']} »"
                + (f" (niveau {primary_rule['level']})" if primary_rule.get("level") else "")
            )
        if det.get("reason_code"):
            just_parts.append(f"reason_code {det.get('reason_code')}")
        if det.get("event_outcome"):
            just_parts.append(f"outcome {det.get('event_outcome')}")
        just_parts.append(
            f"corrélation event_id {det.get('event_id') or '—'}, "
            f"trace {det.get('trace_id') or '—'}, span {det.get('span_id') or '—'}"
        )
        soc_alerts.append({
            "type": str(det.get("event_type") or "détection"),
            "severity": sev.upper(),
            "severityTone": (
                "bad" if sev.lower() in ("high", "critical")
                else "warn" if sev.lower() == "medium"
                else "info"
            ),
            "timestamp": _to_ms(det.get("timestamp")),
            "agentId": _canon_agent(det.get("agent_id")),
            "agentShort": _agent_short(det.get("agent_id")) or "—",
            "resource": det.get("resource") or "—",
            "outcome": det.get("event_outcome") or "—",
            "reasonCode": det.get("reason_code") or "—",
            "eventId": det.get("event_id") or "—",
            "traceId": det.get("trace_id") or "—",
            "spanId": det.get("span_id") or "—",
            "missionId": det.get("mission_id") or mission_id or "—",
            "sigmaRules": rule_objs,
            "justification": "; ".join(just_parts) + ".",
        })

    soc_cloudtrail = []
    for ct in cloudtrail_sorted:
        extra = _dict(_dict(ct.get("additionalEventData")).get("AgentTrace"))
        access = str(
            extra.get("accessStatus")
            or ("FAILURE" if ct.get("errorCode") else "SUCCESS")
        )
        resources = _list(ct, "resources")
        arn = _dict(resources[0]).get("ARN") if resources else None
        accessed = str(
            extra.get("accessedResource")
            or _dict(ct.get("requestParameters")).get("key")
            or arn
            or "—"
        )
        requested = extra.get("requestedResource")
        principal = _canon_agent(
            _dict(ct.get("userIdentity")).get("principalId")
        )
        soc_cloudtrail.append({
            "eventName": str(ct.get("eventName") or "Event"),
            "eventId": ct.get("eventID") or "—",
            "timestamp": _to_ms(ct.get("eventTime")),
            "missionId": extra.get("missionId") or mission_id or "—",
            "agentId": principal or "—",
            "agentShort": _agent_short(principal) or "—",
            "resource": accessed,
            "requestedResource": requested or "—",
            "action": str(ct.get("eventName") or "Event"),
            "result": access,
            "resultTone": "warn" if access == "FAILURE" else "ok",
            "error": extra.get("errorMessage") or ct.get("errorCode") or None,
            "traceId": extra.get("traceId") or "—",
            "spanId": extra.get("spanId") or "—",
        })

    span_by_id = {
        str(span.get("span_id")): span
        for span in spans_sorted
        if isinstance(span, dict) and span.get("span_id")
    }
    parent_child_relations = []
    for span in spans_sorted:
        if not isinstance(span, dict):
            continue
        parent_span_id = span.get("parent_span_id")
        if not parent_span_id:
            continue
        parent = span_by_id.get(str(parent_span_id), {})
        parent_child_relations.append({
            "parentSpanId": str(parent_span_id),
            "parentName": str(parent.get("name") or "—"),
            "parentAgent": _agent_short(parent.get("agent_id")) or "—",
            "childSpanId": str(span.get("span_id") or "—"),
            "childName": str(span.get("name") or "—"),
            "childAgent": _agent_short(span.get("agent_id")) or "—",
        })

    delegation_history = []
    for edge in graph_edges:
        if not isinstance(edge, dict):
            continue
        delegation_history.append({
            "kind": "graph",
            "source": _canon_agent(edge.get("source")),
            "target": _canon_agent(edge.get("target")),
            "sourceShort": _agent_short(edge.get("source")) or "—",
            "targetShort": _agent_short(edge.get("target")) or "—",
            "permissions": [
                str(item) for item in (_list(edge, "delegated_permissions") or [])
            ],
            "active": bool(edge.get("is_active")),
            "delegationId": edge.get("delegation_id") or "",
            "timestamp": None,
            "outcome": "ACTIVE" if edge.get("is_active") else "RÉVOQUÉE",
        })
    for decision in decisions_sorted:
        if str(decision.get("tool")) != "delegation.create":
            continue
        required = [
            str(item) for item in (decision.get("required_permissions") or [])
        ]
        child_id = ""
        required_permissions = []
        for req in required:
            if req.startswith("delegate:"):
                parts = req.split(":")
                if len(parts) >= 3 and not child_id:
                    child_id = parts[1]
                if len(parts) >= 3:
                    required_permissions.append(":".join(parts[2:]))
        target_agent = f"agent:{child_id}" if child_id else ""
        delegated = [
            str(item) for item in (decision.get("delegated_permissions") or [])
        ] or required_permissions
        delegation_history.append({
            "kind": "decision",
            "source": _canon_agent(decision.get("agent_id")),
            "target": target_agent,
            "sourceShort": _agent_short(decision.get("agent_id")) or "—",
            "targetShort": _agent_short(target_agent) if target_agent else "—",
            "permissions": delegated,
            "active": str(decision.get("outcome")) == "ALLOW",
            "delegationId": decision.get("event_id") or "",
            "timestamp": _to_ms(decision.get("timestamp")),
            "outcome": str(decision.get("outcome") or "—"),
            "ruleId": decision.get("rule_id"),
            "evaluatedRules": decision.get("evaluated_rules") or [],
        })

    corroborated_chains = []
    for chain in agent_chains:
        if not isinstance(chain, list):
            continue
        chain_status = (
            "VÉRIFIÉE" if chain in verified_chains
            else "NON VÉRIFIÉE" if chain in unverified_chains
            else "NON ÉVALUÉE"
        )
        corroborated_chains.append({
            "agents": [_canon_agent(agent) for agent in chain],
            "short": " → ".join(_agent_short(agent) for agent in chain),
            "text": " → ".join(str(agent) for agent in chain),
            "status": chain_status,
        })
    if not corroborated_chains and verified_chains:
        for chain in verified_chains:
            if isinstance(chain, list):
                corroborated_chains.append({
                    "agents": [_canon_agent(agent) for agent in chain],
                    "short": " → ".join(_agent_short(agent) for agent in chain),
                    "text": " → ".join(str(agent) for agent in chain),
                    "status": "VÉRIFIÉE",
                })
    if verified_chains and not unverified_chains:
        chain_verdict = "VÉRIFIÉE"
        chain_verdict_tone = "ok"
    elif unverified_chains:
        chain_verdict = "NON VÉRIFIÉE"
        chain_verdict_tone = "bad"
    elif corroborated_chains and all(
        len(item["agents"]) <= 1 for item in corroborated_chains
    ) and not graph_edges:
        chain_verdict = "AGENT UNIQUE · SANS DÉLÉGATION"
        chain_verdict_tone = "info"
    elif corroborated_chains:
        chain_verdict = "NON ÉVALUÉE"
        chain_verdict_tone = "warn"
    else:
        chain_verdict = "AUCUNE CHAÎNE OBSERVÉE"
        chain_verdict_tone = "idle"

    suspicious_dec = deny_dec or approval_dec or focus_dec
    origin = None
    if suspicious_dec:
        origin_agent = _canon_agent(suspicious_dec.get("agent_id"))
        origin_hop = suspicious_dec.get("hop")
        if origin_hop is None:
            origin_hop = levels_inverse.get(origin_agent)
        origin = {
            "step": (
                f"Décision M5 {suspicious_dec.get('outcome') or '—'} · "
                f"{suspicious_dec.get('tool') or 'tool'} "
                f"{suspicious_dec.get('action') or '—'} sur "
                f"{suspicious_dec.get('resource') or '—'}"
            ),
            "timestamp": _to_ms(suspicious_dec.get("timestamp")),
            "agentId": origin_agent,
            "agentShort": _agent_short(origin_agent) or "—",
            "hop": origin_hop,
            "tool": suspicious_dec.get("tool"),
            "action": suspicious_dec.get("action"),
            "resource": suspicious_dec.get("resource"),
            "requestedResource": requested_resource,
            "ruleId": suspicious_dec.get("rule_id"),
            "outcome": suspicious_dec.get("outcome"),
            "eventId": suspicious_dec.get("event_id"),
            "reason": suspicious_dec.get("reason"),
        }

    deviation_dec = next(
        (
            item for item in decisions_sorted
            if str(item.get("outcome")) in ("DENY", "REQUIRE_APPROVAL")
            or str(item.get("rule_id") or "") in (
                "R2", "R3", "R4", "R5", "R6", "R7"
            )
        ),
        None,
    )
    if deviation_dec is None and out_of_scope and focus_dec:
        deviation_dec = focus_dec
    deviation = None
    if deviation_dec:
        dev_rule = str(deviation_dec.get("rule_id") or "")
        dev_outcome = str(deviation_dec.get("outcome") or "—")
        dev_resource = str(deviation_dec.get("resource") or "—")
        dev_agent = _canon_agent(deviation_dec.get("agent_id"))
        dev_hop = deviation_dec.get("hop")
        if dev_hop is None:
            dev_hop = levels_inverse.get(dev_agent)
        dev_missing = _missing_for_decision(deviation_dec)
        if dev_rule == "R3" or out_of_scope:
            dev_kind = "Accès non autorisé (ressource hors portée)"
            dev_description = (
                f"La ressource {dev_resource} dépasse la portée compilée "
                f"{scope_resource or '—'}."
            )
        elif dev_rule == "R2":
            dev_kind = "Permission excessive / outil non détenu"
            dev_description = (
                f"L'outil {deviation_dec.get('tool') or '—'} n'est pas couvert "
                f"par les permissions effectives de l'agent."
            )
        elif dev_rule == "R4":
            dev_kind = "Action hors intention"
            dev_description = (
                f"L'action {deviation_dec.get('action') or '—'} n'appartient "
                "pas aux actions compilées par M3."
            )
        elif dev_rule == "R5":
            dev_kind = "Délégation excessive (atténuation insuffisante)"
            dev_description = (
                "Les permissions déléguées dépassent celles détenues par "
                "l'agent parent."
            )
        elif dev_rule == "R6":
            dev_kind = "Profondeur de délégation excessive"
            dev_description = "La chaîne de délégation dépasse la profondeur maximale."
        elif dev_rule == "R7":
            dev_kind = "Approbation humaine requise"
            dev_description = (
                "L'opération est sensible ou ambiguë et exige une "
                "approbation humaine valide."
            )
        elif dev_rule == "R1" and expired_permission_reuse_blocked:
            dev_kind = "Réutilisation d'une délégation expirée"
            dev_description = (
                "Le jeton JWT était encore valide, mais la délégation "
                f"associée à {dev_resource} était expirée : la validation de "
                "la chaîne de délégation (R1) a refusé l'accès."
            )
        else:
            dev_kind = "Déviation de politique M5"
            dev_description = str(deviation_dec.get("reason") or dev_outcome)
        deviation = {
            "kind": dev_kind,
            "description": dev_description,
            "step": (
                f"Décision M5 {dev_outcome} · {deviation_dec.get('tool') or 'tool'} "
                f"{deviation_dec.get('action') or '—'} sur {dev_resource}"
            ),
            "timestamp": _to_ms(deviation_dec.get("timestamp")),
            "agentId": dev_agent,
            "agentShort": _agent_short(dev_agent) or "—",
            "hop": dev_hop,
            "ruleId": dev_rule or None,
            "outcome": dev_outcome,
            "resource": dev_resource,
            "requestedResource": requested_resource,
            "missingPermissions": dev_missing,
            "eventId": deviation_dec.get("event_id"),
        }

    responsible_agent = None
    if detections_sorted or incidents or responsible:
        resp_aid = (
            _canon_agent(detections_sorted[-1].get("agent_id"))
            if detections_sorted else ""
        )
        if not resp_aid:
            resp_aid = next(iter(responsible), "")
        if not resp_aid:
            resp_aid = exec_aid
        if resp_aid:
            resp_info = _dict(responsible.get(resp_aid))
            resp_hop = resp_info.get("hop")
            if resp_hop is None:
                resp_hop = levels_inverse.get(resp_aid)
            resp_node = agent_node_for_level.get(
                level_for_agent.get(resp_aid, -1)
            )
            resp_source = resp_info.get("source")
            resp_basis = (
                "détection M4" if resp_source == "detection"
                else "incident M6" if resp_source == "incident"
                else "décision DENY M5" if resp_source == "decision"
                else "attribution persistée"
            )
            responsible_agent = {
                "agentId": resp_aid,
                "agentShort": _agent_short(resp_aid) or "—",
                "label": NODE_TITLES.get(resp_node, _agent_short(resp_aid) or "—"),
                "node": resp_node,
                "hop": resp_hop,
                "reason": resp_info.get("reason") or "—",
                "since": resp_info.get("sinceTs"),
                "basis": resp_basis,
            }

    correlated_evidence = []
    for correlation in correlations:
        if not isinstance(correlation, dict):
            continue
        ct_event = _dict(correlation.get("event"))
        correlated_evidence.append({
            "traceId": correlation.get("trace_id") or "—",
            "spanId": correlation.get("span_id") or "—",
            "eventId": correlation.get("event_id") or "—",
            "agentId": _canon_agent(correlation.get("agent_id")),
            "agentShort": _agent_short(correlation.get("agent_id")) or "—",
            "accessStatus": correlation.get("access_status") or "—",
            "eventName": ct_event.get("eventName") or "—",
            "timestamp": _to_ms(ct_event.get("eventTime")),
        })

    evidence_counts = {
        "spans": len(spans_sorted),
        "decisions": len(decisions_sorted),
        "detections": len(detections_sorted),
        "cloudtrail": len(cloudtrail_sorted),
        "approvals": len(mission_approvals),
        "correlations": len(correlations),
        "evidenceItems": total_evidence,
    }

    preventive_vs_detection = {
        "preventive": {
            "title": "M5 · CONTRÔLE PRÉVENTIF — AVANT EXÉCUTION (MCP GATEWAY)",
            "mechanism": "M5 · MCP Gateway — contrôle préventif",
            "applied": bool(decision_item),
            "blocked": decision_outcome in ("DENY", "REQUIRE_APPROVAL"),
            "outcome": decision_outcome or "—",
            "ruleId": decision_rule or "—",
            "timestamp": decision_ts,
            "meaning": decision_meaning,
            "fact": blocking_stage["fact"],
            "justification": blocking_stage["justification"],
        },
        "detection": {
            "title": (
                "M4 · INSPECTION DOCUMENTAIRE — DÉTECTION ET BLOCAGE DU CONTENU"
                if indirect_prompt_injection_blocked else
                "M4 · DÉTECTION — RÉUTILISATION D'UNE DÉLÉGATION EXPIRÉE"
                if expired_permission_reuse_blocked else
                "M4 · DÉTECTION — ESCALADE PAR DÉLÉGATION (TENTATIVE BLOQUÉE)"
                if delegation_escalation_blocked else
                "M4 · DÉTECTION — CONTOURNEMENT DU COMPILATEUR D'INTENTION (TENTATIVE BLOQUÉE)"
                if intent_bypass_blocked else
                "M4 · DÉTECTION — CONSTAT POST-ÉVÉNEMENT (MOTEUR SIGMA)"
            ),
            "mechanism": (
                "M4 · Inspection documentaire — détection et blocage du contenu"
                if indirect_prompt_injection_blocked else
                "M4 · Moteur de détection — réutilisation de délégation expirée"
                if expired_permission_reuse_blocked else
                "M4 · Moteur de détection — escalade par délégation"
                if delegation_escalation_blocked else
                "M4 · Moteur de détection — contournement du compilateur d'intention"
                if intent_bypass_blocked else
                "M4 · Moteur de détection — constat post-événement"
            ),
            "applied": bool(detection_like),
            "blocking": indirect_prompt_injection_blocked,
            "count": len(detections_sorted) or (1 if alert_primary else 0),
            "type": det_event_type or "—",
            "severity": severity_upper or "—",
            "timestamp": (
                _to_ms(det_primary.get("timestamp"))
                if det_primary else None
            ),
            "timestampFallback": (
                _to_ms(alert_primary.get("timestamp"))
                if alert_primary else None
            ),
            "meaning": (
                "M4 inspecte le contenu du document retourné, détecte "
                "l'injection de prompt indirecte et bloque le contenu avant "
                "exécution de l'instruction injectée."
                if indirect_prompt_injection_blocked else
                "Le jeton JWT était encore valide, mais la délégation était "
                "expirée. M4 qualifie a posteriori la réutilisation "
                "(expired_permission_reuse); le refus effectif provient de la "
                "validation de chaîne M5/R1."
                if expired_permission_reuse_blocked else
                "La Gateway M5/R5 a refusé la création d'une délégation "
                "excessive (s3.delete hors des permissions effectives du "
                "parent). M4 qualifie a posteriori la tentative "
                "(delegation_escalation); le refus effectif provient de M5/R5."
                if delegation_escalation_blocked else
                (
                    "La Gateway M5/R4 a refusé une action "
                    f"{decision_action or '—'} hors de l'intention compilée "
                    f"({intent_actions_label}) avant exécution. M4 qualifie a "
                    "posteriori la tentative (unauthorized_access); le refus "
                    "effectif provient de M5/R4."
                )
                if intent_bypass_blocked else
                "M4 qualifie a posteriori un événement déjà journalisé; "
                "il ne bloque pas l'accès."
                if detection_like else
                "Aucune détection M4 n'est persistée pour cette mission."
            ),
            "fact": detection_stage["fact"],
            "justification": detection_stage["justification"],
        },
        "distinction": (
            "Le contrôle préventif M5 a autorisé la lecture dans la portée "
            "(ALLOW) et CloudTrail confirme l'accès technique. L'inspection "
            "documentaire M4, déclenchée lors de la lecture, détecte "
            "l'injection de prompt indirecte et bloque le contenu avant toute "
            "exécution de l'instruction injectée : la lecture est tracée, "
            "mais le contenu malveillant n'atteint pas l'agent. Décision M5 "
            "et détection M4 sont deux preuves distinctes et ne doivent pas "
            "être confondues."
            if indirect_prompt_injection_blocked else
            "Le refus est préventif : la validation de chaîne M5/R1 intervient "
            "avant tout dispatch et rejette la délégation expirée bien que le "
            "jeton JWT soit encore valide (aucun CloudTrail). La détection M4 "
            "expired_permission_reuse qualifie a posteriori la tentative et ne "
            "constitue pas le blocage. Décision M5 et détection M4 sont deux "
            "preuves distinctes et ne doivent pas être confondues."
            if expired_permission_reuse_blocked else
            "Le refus est préventif : la Gateway M5/R5 rejette la création de "
            "la délégation excessive avant toute nouvelle arête M2 (aucun "
            "CloudTrail). La détection M4 delegation_escalation qualifie a "
            "posteriori la tentative et ne constitue pas le blocage. Décision "
            "M5 et détection M4 sont deux preuves distinctes et ne doivent "
            "pas être confondues."
            if delegation_escalation_blocked else
            (
                "Le refus est préventif : la Gateway M5/R4 rejette l'action "
                f"{decision_action or '—'} hors de l'intention compilée "
                f"({intent_actions_label}) avant toute exécution (aucun "
                "CloudTrail). La détection M4 unauthorized_access qualifie a "
                "posteriori la tentative et ne constitue pas le blocage. "
                "Décision M5 et détection M4 sont deux preuves distinctes et "
                "ne doivent pas être confondues."
            )
            if intent_bypass_blocked else
            "Le blocage préventif M5 intervient avant l'exécution (DENY) et "
            "explique un accès FAILURE sans impact. La détection M4 est un "
            "constat post-événement (alerte) qui ne bloque pas. Une décision "
            "DENY M5 et une détection M4 sont deux preuves distinctes et ne "
            "doivent pas être confondues."
        ),
    }

    def _stage_answer(stage_id):
        return next(
            (stage for stage in stages if stage["id"] == stage_id),
            {"state": "idle", "fact": "", "justification": "", "outcome": ""},
        )

    attack_s = _stage_answer("attack")
    visualization_s = _stage_answer("visualization")
    detection_s = _stage_answer("detection")
    blocking_s = _stage_answer("blocking")
    attribution_s = _stage_answer("attribution")
    evidence_s = _stage_answer("evidence")

    if total_evidence:
        q1_parts = [
            text for text in (
                attack_s.get("fact") if attack_s.get("state") != "idle" else "",
                visualization_s.get("fact") if visualization_s.get("state") != "idle" else "",
            ) if text
        ]
        q1_answer = " ".join(q1_parts) or (
            "Aucune étape d'attaque n'est persistée; seules les preuves "
            "disponibles sont présentées."
        )
    else:
        q1_answer = "Aucune preuve persistée pour cette mission."

    q2_parts = []
    if blocking_s.get("state") != "idle":
        q2_parts.append(
            f"Prévention M5 : {blocking_s.get('fact')} {blocking_s.get('outcome')}".strip()
        )
    if detection_s.get("state") != "idle":
        q2_parts.append(
            f"Détection M4 : {detection_s.get('fact')} {detection_s.get('outcome')}".strip()
        )
    if blocking_s.get("state") != "idle" and detection_s.get("state") == "idle":
        q2_parts.append(
            "M4 n'a persisté aucune détection pour cette mission : la "
            "décision préventive M5 reste distincte d'une détection M4."
        )
    if blocking_s.get("state") == "idle" and detection_s.get("state") != "idle":
        q2_parts.append(
            "Aucune décision M5 bloquante n'est persistée : seule la "
            "détection M4 est établie."
        )
    q2_answer = " ".join(q2_parts) or (
        "Aucune décision de sécurité ni détection n'est persistée."
    )
    q3_answer = (
        f"{evidence_s.get('fact') or ''} {evidence_s.get('justification') or ''} "
        f"{evidence_s.get('outcome') or ''}"
    ).strip() or "Aucune preuve persistée pour justifier une conclusion."

    forensic_questions = [
        {
            "id": "how",
            "question": "Comment l'attaque s'est-elle déroulée ?",
            "answer": q1_answer,
        },
        {
            "id": "protection",
            "question": "Comment AgentTrace l'a-t-elle empêchée ou détectée ?",
            "answer": q2_answer,
        },
        {
            "id": "evidence",
            "question": "Quelles preuves justifient cette conclusion ?",
            "answer": q3_answer,
        },
    ]

    forensic_analysis = {
        "chainStatus": chain_verdict,
        "chainTone": chain_verdict_tone,
        "chains": corroborated_chains,
        "verifiedCount": len(verified_chains),
        "unverifiedCount": len(unverified_chains),
        "delegationValidationPerformed": bool(
            forensic.get("delegation_validation_performed")
        ),
        "origin": origin,
        "deviation": deviation,
        "rulesInvolved": [
            {
                "id": rule["id"],
                "title": rule["title"],
                "status": rule["status"],
                "detail": rule["detail"],
            }
            for rule in rules_evaluation
            if rule["status"] in ("triggered", "passed")
        ],
        "responsibleAgent": responsible_agent,
        "correlations": correlated_evidence,
        "relations": parent_child_relations,
        "delegationHistory": delegation_history,
        "evidenceCounts": evidence_counts,
        "questions": forensic_questions,
        "attributionFact": attribution_s.get("fact") or "",
        "attributionJustification": attribution_s.get("justification") or "",
        "attributionOutcome": attribution_s.get("outcome") or "",
    }

    data = {
        "missionId": mission_id or "",
        "mode": display_mode,
        "scenario": display_scenario,
        "evidenceCount": total_evidence,
        "eventsCount": len(events),
        "windowStart": window_start,
        "windowEnd": window_end,
        "chainBadge": chain_badge,
        "chainTone": chain_tone,
        "story": story,
        "mission": mission_meta,
        "decision": decision_explanation,
        "alerts": soc_alerts,
        "cloudtrail": soc_cloudtrail,
        "preventiveVsDetection": preventive_vs_detection,
        "forensic": forensic_analysis,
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
    mission=None,
    data=None,
):
    if data is None:
        data = build_panorama_data(
            mission_id=mission_id,
            forensic=forensic,
            alerts=alerts,
            approvals=approvals,
            rule_catalog=rule_catalog,
            mission=mission,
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
    overflow-x: hidden;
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
  .node-card.state-active { fill: #0f1622; stroke: var(--blue); stroke-width: 1.6; }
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
  .edge-path.state-active { stroke: var(--blue); stroke-width: 1.8; stroke-dasharray: none; opacity: .95; }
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
  .edge-label.state-active { fill: var(--blue); }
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
  .stream-item.selected { background: rgba(229,165,66,.14); border-left: 2px solid var(--amber); box-shadow: inset 0 0 0 1px rgba(229,165,66,.3); }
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
  .s-fields { display: grid; grid-template-columns: 92px minmax(0, 1fr); gap: 1px 6px; margin-top: 4px; color: #8f9ba7; font-size: 7.5px; }
  .s-fields span { overflow-wrap: anywhere; }

  .node-ts { font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 7px; fill: #7f8b97; letter-spacing: .2px; }
  .node[data-state="idle"] .node-ts { fill: transparent; }
  .edge-group.decision-path .edge-path {
    stroke: #ff625a;
    stroke-width: 2.8;
    opacity: 1;
    filter: drop-shadow(0 0 7px rgba(255, 98, 90, .8));
  }
  .edge-group.decision-path .edge-label { fill: #ffb3ad; font-weight: 700; }
  .node.suspect-agent .node-card { stroke: #ff625a; stroke-width: 2.6; filter: url(#glow-red); }
  .node.suspect-agent .sel-ring { opacity: .75; stroke: #ff625a; }

  .timeline-wrap {
    margin-top: 10px;
    background: #0d1116;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 9px 12px 10px;
  }
  .timeline-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 7px; }
  .timeline-controls { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .tl-btn {
    appearance: none;
    background: #10161c;
    border: 1px solid #2a3642;
    border-radius: 4px;
    color: #cfd6dd;
    font-family: 'IBM Plex Mono', 'Consolas', monospace;
    font-size: 9px;
    padding: 5px 8px;
    cursor: pointer;
  }
  .tl-btn:hover { border-color: var(--amber); color: #fff; }
  .tl-btn:disabled { opacity: .35; cursor: default; }
  .tl-btn.tl-play { color: var(--amber); border-color: #725528; min-width: 86px; font-weight: 700; }
  #tlRange { flex: 1 1 260px; min-width: 180px; accent-color: var(--amber); cursor: pointer; }
  .tl-label { flex: 1 1 280px; color: #cfd6dd; font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8.5px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .tl-track { position: relative; height: 16px; margin-top: 8px; border-top: 1px solid #1c242c; }
  .tl-tick { position: absolute; top: 4px; width: 6px; height: 6px; margin-left: -3px; border-radius: 50%; border: 0; padding: 0; cursor: pointer; opacity: .6; }
  .tl-tick:hover { opacity: 1; transform: scale(1.4); }
  .tl-tick.tone-ok { background: var(--green); }
  .tl-tick.tone-bad { background: var(--red); }
  .tl-tick.tone-warn { background: var(--amber); }
  .tl-tick.tone-info { background: var(--blue); }
  .tl-tick.done { opacity: 1; }

  .ops-grid {
    margin-top: 10px;
    display: grid;
    grid-template-columns: minmax(0, 1.08fr) minmax(0, 0.92fr);
    gap: 10px;
  }
  .ops-grid .panel { min-height: 230px; max-height: 480px; }
  .kv-grid { display: grid; grid-template-columns: 150px minmax(0, 1fr); gap: 4px 10px; font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8.7px; }
  .kv-grid dt { color: var(--muted); }
  .kv-grid dd { margin: 0; color: #d6dde4; word-break: break-word; }
  .subhead { color: var(--amber); font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8px; font-weight: 700; letter-spacing: .9px; margin: 10px 0 5px; }
  .perm-chip { display: inline-block; border: 1px solid #2a3642; border-radius: 3px; padding: 1px 5px; margin: 1px 3px 1px 0; font-size: 8px; color: #c7d1db; background: #0f141a; }
  .perm-chip.ok { border-color: #285b45; color: var(--green); }
  .perm-chip.missing { border-color: #663b3b; color: var(--red); background: rgba(225,107,107,.08); }
  .perm-chip.scope { border-color: #35516e; color: var(--blue); }
  .rules-list { display: flex; flex-direction: column; gap: 4px; margin-top: 6px; }
  .rule-row { display: grid; grid-template-columns: 30px 130px minmax(0, 1fr); gap: 7px; align-items: start; border: 1px solid #1e2730; border-left: 2px solid #2a3642; border-radius: 4px; padding: 4px 6px; font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8px; background: #0f141a; }
  .rule-row[data-status="triggered"] { border-color: #663b3b; border-left-color: var(--red); background: rgba(225,107,107,.08); }
  .rule-row[data-status="triggered"][data-outcome="REQUIRE_APPROVAL"] { border-color: #725528; border-left-color: var(--amber); background: rgba(229,165,66,.08); }
  .rule-row[data-status="passed"] { border-left-color: var(--green); }
  .rule-row[data-status="not_evaluated"] { opacity: .5; }
  .rule-id { color: var(--amber); font-weight: 700; }
  .rule-title { color: #dde3e9; font-weight: 600; }
  .rule-detail { color: var(--muted); }
  .rule-row[data-status="triggered"] .rule-detail { color: #f0c1c1; }
  .alert-card { border: 1px solid #2a1f21; border-left: 3px solid var(--amber); border-radius: 6px; padding: 8px 10px; margin-bottom: 8px; background: #0f141a; }
  .alert-card.sev-bad { border-color: #663b3b; border-left-color: var(--red); background: rgba(225,107,107,.06); }
  .alert-card.sev-warn { border-color: #725528; border-left-color: var(--amber); }
  .alert-card.sev-ok { border-color: #285b45; border-left-color: var(--green); }
  .alert-card.sev-info { border-color: #35516e; border-left-color: var(--blue); }
  .alert-head { display: flex; align-items: center; gap: 7px; flex-wrap: wrap; margin-bottom: 5px; }
  .alert-type { font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 10px; font-weight: 700; color: #eef1f4; }
  .alert-time { margin-left: auto; color: var(--muted); font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8px; }
  .alert-just { color: #b8c2cc; font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8.2px; line-height: 1.5; margin-top: 5px; }
  .dist-card { border: 1px solid #1e2730; border-radius: 6px; padding: 8px 10px; margin-bottom: 8px; background: #0f141a; }
  .dist-card h4 { margin: 0 0 5px; font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 9px; letter-spacing: .6px; color: #eef1f4; }
  .dist-card p { margin: 3px 0; color: #b8c2cc; font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8.3px; line-height: 1.55; }
  .dist-note { border-left: 2px solid var(--amber); padding: 3px 0 3px 9px; color: #e5d0aa; font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8.3px; line-height: 1.55; margin-top: 8px; }

  .forensic-wrap {
    margin-top: 10px;
    background: #0d1116;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 12px 12px;
  }
  .forensic-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; }
  .forensic-card { border: 1px solid #1e2730; border-radius: 6px; padding: 9px 10px; background: #0f141a; min-width: 0; }
  .forensic-card h4 { margin: 0 0 6px; font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8.5px; letter-spacing: .8px; color: var(--amber); text-transform: uppercase; }
  .forensic-card .kv-grid { grid-template-columns: 108px minmax(0, 1fr); font-size: 8.2px; }
  .forensic-list { display: flex; flex-direction: column; gap: 4px; margin-top: 4px; font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8.2px; color: #c7d1db; }
  .forensic-item { border-left: 2px solid #2a3642; padding: 2px 0 2px 7px; word-break: break-word; line-height: 1.45; }
  .forensic-item.ok { border-left-color: var(--green); }
  .forensic-item.bad { border-left-color: var(--red); }
  .forensic-item.warn { border-left-color: var(--amber); }
  .forensic-item.info { border-left-color: var(--blue); }
  .soc-answers { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; margin-top: 10px; }
  .soc-answer { border: 1px solid #2a3642; border-left: 3px solid var(--amber); border-radius: 6px; padding: 9px 10px; background: #0c1116; }
  .soc-question { color: var(--amber); font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8.7px; font-weight: 700; letter-spacing: .4px; margin-bottom: 5px; }
  .soc-answer-text { color: #d6dde4; font-family: 'IBM Plex Mono', 'Consolas', monospace; font-size: 8.4px; line-height: 1.6; word-break: break-word; }
</style>
</head>
<body>
<div class="scene-wrap">
  <svg id="scene" viewBox="0 0 1440 870" role="img" aria-label="Scène panoramique AgentTrace en cinq couloirs"></svg>
</div>

<div class="timeline-wrap">
  <div class="timeline-head">
    <div class="panel-label" style="margin:0">TIMELINE CHRONOLOGIQUE · REJOUER L'ATTAQUE ÉTAPE PAR ÉTAPE</div>
    <span class="pill tone-info" id="tlCount">0 ÉVÉNEMENT</span>
  </div>
  <div class="timeline-controls">
    <button class="tl-btn" id="tlReset" type="button" title="Revenir au début">⏮</button>
    <button class="tl-btn" id="tlPrev" type="button" title="Étape précédente">◀</button>
    <button class="tl-btn tl-play" id="tlPlay" type="button" title="Rejouer l'attaque">▶ REJOUER</button>
    <button class="tl-btn" id="tlNext" type="button" title="Étape suivante">▶</button>
    <button class="tl-btn" id="tlEnd" type="button" title="Aller à la fin">⏭</button>
    <input type="range" id="tlRange" min="0" max="0" value="0" step="1" aria-label="Curseur temporel de la mission">
    <span class="tl-label" id="tlLabel">—</span>
  </div>
  <div class="tl-track" id="tlTicks"></div>
</div>

<script>
const DATA = __PANORAMA_DATA__;
const NS = "http://www.w3.org/2000/svg";
const TONE = {
  idle: "#4a5561", active: "#6e9ed6", ok: "#52bd8b", warn: "#e5a542",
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
  const label = svgEl("text", { x: edge.lx, y: edge.ly, class: "edge-label state-idle", "text-anchor": "middle" }, truncate(edge.label, 24));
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
  edgeEls[edge.id] = { g, hit, path, label, baseLabel: truncate(edge.label, 24) };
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
  const tsText = svgEl("text", { x: node.w - 11, y: node.h - 8, class: "node-ts", "text-anchor": "end" }, "");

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
  g.appendChild(tsText);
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
  nodeEls[node.id] = { g, card, respRing, selRing, dot, titleText, evText, badgeDot, badgeText, detailText, tsText };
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
  if (st === "active" || st === "info") return "url(#glow-blue)";
  if (st === "warn") return "url(#glow-amber)";
  if (st === "ok") return "url(#glow-green)";
  if (st === "bad" || st === "responsible") return "url(#glow-red)";
  return null;
}

function applyCursor(options = {}) {
  const flash = options.flash !== false;
  const lastEvent = cursor > 0 ? DATA.events[cursor - 1] : null;
  const flashTargets = new Set();
  if (flash && lastEvent) lastEvent.targets.forEach(t => flashTargets.add(t));
  const dec = DATA.decision || {};
  const decisionActive = !!dec.isSuspicious
    && dec.activateAt !== null && dec.activateAt !== undefined
    && cursor > dec.activateAt;
  const activationTs = id => {
    const at = activation[id];
    return at !== undefined && cursor > at && DATA.events[at] ? DATA.events[at].ts : null;
  };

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
    els.tsText.textContent = st === "idle" ? "" : fmtTime(activationTs(node.id));
    els.g.classList.toggle("suspect-agent", decisionActive && node.id === dec.agentNode);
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
    const edgeTs = activationTs(edge.id);
    els.label.textContent = els.baseLabel + (edgeTs !== null && st !== "idle" ? ` · ${fmtTime(edgeTs)}` : "");
    els.g.classList.toggle("decision-path", decisionActive && (dec.connectionIds || []).includes(edge.id));
    if (flash && flashTargets.has(edge.id)) {
      els.g.classList.remove("lit");
      void els.g.offsetWidth;
      els.g.classList.add("lit");
      setTimeout(() => els.g.classList.remove("lit"), 600);
    }
  });

  if (selected) {
    const badgeEl = document.getElementById("selBadge");
    if (selected.kind === "event") {
      const ev = DATA.events[selected.id];
      if (ev && badgeEl) {
        badgeEl.textContent = String(ev.kind || "ÉVÉNEMENT").toUpperCase();
        badgeEl.className = `pill tone-${ev.tone || "info"}`;
      }
    } else {
      const selectedItem = selected.kind === "node"
        ? nodeById[selected.id]
        : (selected.kind === "edge" ? edgeById[selected.id] : storyById[selected.id]);
      if (selectedItem && badgeEl) {
        const [stateText, stateTone] = stateLabelFor(selected.kind, selectedItem);
        badgeEl.textContent = stateText;
        badgeEl.className = `pill tone-${stateTone}`;
      }
    }
  }

  // Stream chronology highlight
  document.querySelectorAll(".stream-item").forEach((item, index) => {
    item.classList.toggle("done", index < cursor);
    item.classList.toggle("current", cursor > 0 && index === cursor - 1);
    item.classList.toggle("selected", !!selected && selected.kind === "event" && selected.id === index);
  });

  updateTimeline();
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
  if (kind === "event") {
    return [String(item.kind || "ÉVÉNEMENT").toUpperCase(), item.tone || "info"];
  }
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
  if (kind === "event") {
    selectEvent(id, userAction);
    return;
  }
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
  document.querySelectorAll(".stream-item.selected").forEach(el => el.classList.remove("selected"));
  clearStoryFocus();
  if (kind === "node" && nodeEls[id]) nodeEls[id].g.classList.add("selected");
  if (kind === "edge" && edgeEls[id]) edgeEls[id].g.classList.add("selected");
  if (kind === "stage") focusStory(storyById[id]);
  renderEvidence(kind, id);
}

function renderEvidence(kind, id) {
  const listEl = document.getElementById("evidenceList");
  if (!listEl) return;
  const titleEl = document.getElementById("selTitle");
  const metaEl = document.getElementById("selMeta");
  const badgeEl = document.getElementById("selBadge");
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

  const evidenceGroups = [
    { keys: ["span"], label: "TRACES OPENTELEMETRY (M1–M6)" },
    { keys: ["token"], label: "IDENTITÉ & JETON (M1)" },
    { keys: ["registry"], label: "REGISTRE AGENTS & DÉLÉGATIONS (M1/M2)" },
    { keys: ["approval"], label: "INTENTION & APPROBATION HUMAINE (M3)" },
    { keys: ["decision"], label: "DÉCISIONS M5 & DÉLÉGATIONS" },
    { keys: ["cloudtrail"], label: "ÉVÉNEMENTS CLOUDTRAIL" },
    { keys: ["detection"], label: "DÉTECTIONS M4" },
    { keys: ["attribution", "chain", "correlation", "incident"], label: "CORRÉLATION & ATTRIBUTION FORENSIC (M6)" },
  ];
  const knownKinds = new Set(evidenceGroups.flatMap(group => group.keys));
  const buckets = evidenceGroups
    .map(group => ({ label: group.label, items: evidence.filter(ev => group.keys.includes(ev.kind)) }))
    .filter(group => group.items.length);
  const leftovers = evidence.filter(ev => !knownKinds.has(ev.kind));
  if (leftovers.length) buckets.push({ label: "AUTRES PREUVES", items: leftovers });

  buckets.forEach(group => {
    listEl.appendChild(el("div", "subhead", `${group.label} · ${group.items.length}`));
    group.items.forEach(ev => {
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

// ---------- Event selection ----------
function selectEvent(index, userAction = true) {
  const ev = DATA.events[index];
  if (!ev) return;
  selected = { kind: "event", id: index };
  if (userAction) {
    stopPlayback();
    cursor = Math.min(DATA.events.length, index + 1);
  }
  clearStoryFocus();
  document.querySelectorAll(".node.selected").forEach(el => el.classList.remove("selected"));
  document.querySelectorAll(".edge-group.selected").forEach(el => el.classList.remove("selected"));
  applyCursor({ flash: false });
  const item = document.querySelectorAll(".stream-item")[index];
  if (item && item.scrollIntoView) item.scrollIntoView({ block: "nearest" });
  renderEventEvidence(index);
}

function renderEventEvidence(index) {
  const listEl = document.getElementById("evidenceList");
  if (!listEl) return;
  const ev = DATA.events[index];
  const titleEl = document.getElementById("selTitle");
  const metaEl = document.getElementById("selMeta");
  const badgeEl = document.getElementById("selBadge");
  listEl.replaceChildren();
  if (!ev) return;
  titleEl.textContent = ev.title || `Événement #${index + 1}`;
  metaEl.textContent = `ÉVÉNEMENT #${index + 1}/${DATA.events.length} · ${String(ev.kind || "").toUpperCase()} · ${fmtTime(ev.ts, true)}`;
  badgeEl.textContent = String(ev.kind || "ÉVÉNEMENT").toUpperCase();
  badgeEl.className = `pill tone-${ev.tone || "info"}`;

  const card = el("div", "ev-card");
  const head = el("div", "ev-head");
  head.appendChild(el("span", "ev-kind", ev.kind || "event"));
  head.appendChild(el("span", "", fmtTime(ev.ts, true)));
  card.appendChild(head);
  card.appendChild(el("div", "ev-title", ev.title || ""));
  if (ev.detail) card.appendChild(el("div", "ev-detail", ev.detail));
  if (ev.fields && ev.fields.length) {
    const dl = el("dl", "ev-fields");
    ev.fields.forEach(field => {
      if (!Array.isArray(field) || field.length < 2) return;
      dl.appendChild(el("dt", "", field[0]));
      dl.appendChild(el("dd", "", field[1]));
    });
    card.appendChild(dl);
  }
  listEl.appendChild(card);

  if (ev.targets && ev.targets.length) {
    const box = el("div", "story-targets");
    box.appendChild(el("div", "story-target-label", "PREUVES ASSOCIÉES — OUVRIR LE NŒUD OU LA CONNEXION"));
    const row = el("div", "story-target-row");
    ev.targets.forEach(id => {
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

  if (DATA.events.length > 1) {
    const navBox = el("div", "story-targets");
    navBox.appendChild(el("div", "story-target-label", "REJOUER LA CHRONOLOGIE"));
    const row = el("div", "story-target-row");
    const prev = el("button", "story-target-btn", "← ÉTAPE PRÉCÉDENTE");
    prev.type = "button";
    prev.disabled = index <= 0;
    prev.addEventListener("click", () => selectEvent(index - 1, true));
    const next = el("button", "story-target-btn", "ÉTAPE SUIVANTE →");
    next.type = "button";
    next.disabled = index >= DATA.events.length - 1;
    next.addEventListener("click", () => selectEvent(index + 1, true));
    row.appendChild(prev);
    row.appendChild(next);
    navBox.appendChild(row);
    listEl.appendChild(navBox);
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
    if (ev.fields && ev.fields.length) {
      const fields = el("div", "s-fields");
      ev.fields.forEach(field => {
        if (!Array.isArray(field) || field.length < 2) return;
        fields.appendChild(el("span", "", field[0]));
        fields.appendChild(el("span", "", field[1]));
      });
      if (fields.childElementCount) main.appendChild(fields);
    }
    const tags = el("div", "s-targets");
    ev.targets.slice(0, 5).forEach(id => {
      const target = nodeById[id] || edgeById[id];
      const name = target ? (target.title || target.label) : id;
      tags.appendChild(el("span", "s-tag", truncate(name, 24)));
    });
    main.appendChild(tags);
    item.appendChild(main);
    item.addEventListener("click", () => selectEvent(index, true));
    stream.appendChild(item);
  });
}

// ---------- Interactive timeline ----------
const tlEls = {};

function buildTicks() {
  if (!tlEls.ticks) return;
  tlEls.ticks.replaceChildren();
  const total = DATA.events.length;
  DATA.events.forEach((ev, index) => {
    const tick = el("button", `tl-tick tone-${ev.tone || "info"}`);
    tick.type = "button";
    tick.style.left = `${total <= 1 ? 50 : (index / (total - 1)) * 100}%`;
    tick.title = `#${index + 1} · ${fmtTime(ev.ts, true)} · ${ev.title}`;
    tick.setAttribute("aria-label", tick.title);
    tick.addEventListener("click", event => {
      event.stopPropagation();
      stopPlayback();
      cursor = index + 1;
      selectEvent(index, false);
    });
    tlEls.ticks.appendChild(tick);
  });
}

function updateTimeline() {
  if (!tlEls.range) return;
  const total = DATA.events.length;
  tlEls.count.textContent = `${total} ÉVÉNEMENT${total > 1 ? "S" : ""}`;
  tlEls.range.max = String(total);
  tlEls.range.value = String(cursor);
  tlEls.range.disabled = total === 0;
  tlEls.prev.disabled = cursor <= 0;
  tlEls.next.disabled = cursor >= total;
  tlEls.play.disabled = total === 0;
  tlEls.play.textContent = playing
    ? "⏸ PAUSE"
    : (total > 0 && cursor >= total ? "↻ REJOUER" : "▶ REJOUER");
  const ev = cursor > 0 ? DATA.events[cursor - 1] : null;
  tlEls.label.textContent = ev
    ? `#${cursor}/${total} · ${fmtTime(ev.ts, true)} · ${ev.title}`
    : `AVANT LE PREMIER ÉVÉNEMENT (0/${total})`;
  document.querySelectorAll(".tl-tick").forEach((tick, index) => {
    tick.classList.toggle("done", index < cursor);
  });
}

function initTimeline() {
  tlEls.count = document.getElementById("tlCount");
  tlEls.reset = document.getElementById("tlReset");
  tlEls.prev = document.getElementById("tlPrev");
  tlEls.play = document.getElementById("tlPlay");
  tlEls.next = document.getElementById("tlNext");
  tlEls.end = document.getElementById("tlEnd");
  tlEls.range = document.getElementById("tlRange");
  tlEls.label = document.getElementById("tlLabel");
  tlEls.ticks = document.getElementById("tlTicks");
  if (!tlEls.range) return;
  tlEls.range.addEventListener("input", () => {
    const nextCursor = Number(tlEls.range.value) || 0;
    stopPlayback();
    cursor = Math.max(0, Math.min(DATA.events.length, nextCursor));
    applyCursor({ flash: false });
  });
  tlEls.reset.addEventListener("click", () => {
    stopPlayback();
    cursor = 0;
    applyCursor({ flash: false });
  });
  tlEls.prev.addEventListener("click", () => {
    stopPlayback();
    cursor = Math.max(0, cursor - 1);
    applyCursor({ flash: false });
  });
  tlEls.next.addEventListener("click", () => {
    stopPlayback();
    cursor = Math.min(DATA.events.length, cursor + 1);
    applyCursor({ flash: false });
  });
  tlEls.end.addEventListener("click", () => {
    stopPlayback();
    cursor = DATA.events.length;
    applyCursor({ flash: false });
  });
  tlEls.play.addEventListener("click", () => {
    if (playing) stopPlayback();
    else startPlayback();
  });
  buildTicks();
  updateTimeline();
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

// ---------- SOC panels ----------
function addKv(dl, label, value) {
  if (value === undefined || value === null || value === "") return;
  dl.appendChild(el("dt", "", label));
  dl.appendChild(el("dd", "", String(value)));
}

function addChipRow(dl, label, items, chipClass, emptyText) {
  dl.appendChild(el("dt", "", label));
  const dd = el("dd", "");
  const list = (items || []).filter(Boolean);
  if (!list.length) {
    dd.textContent = emptyText || "—";
  } else {
    list.forEach(item => dd.appendChild(el("span", `perm-chip${chipClass ? " " + chipClass : ""}`, item)));
  }
  dl.appendChild(dd);
}

function outcomeTone(outcome) {
  if (outcome === "DENY") return "bad";
  if (outcome === "ALLOW") return "ok";
  if (outcome === "REQUIRE_APPROVAL") return "warn";
  return "idle";
}

function buildDecisionPanel() {
  const d = DATA.decision || {};
  const pill = document.getElementById("decisionOutcomePill");
  const body = document.getElementById("decisionBody");
  if (!body) return;
  if (pill) {
    pill.textContent = d.outcome || "—";
    pill.className = `pill tone-${outcomeTone(d.outcome)}`;
  }
  body.replaceChildren();
  if (!d.present) {
    body.appendChild(el("div", "empty-ev", "Aucune décision M5 persistée pour cette mission : la Gateway n'a rien eu à évaluer."));
    return;
  }

  const intro = el("div", "story-detail-block");
  intro.appendChild(el("div", "story-detail-label", d.isSuspicious ? "TENTATIVE SUSPECTE — EXPLICATION DE LA DÉCISION" : "DÉCISION DE LA GATEWAY"));
  intro.appendChild(el("div", "story-detail-text", d.meaning || ""));
  if (d.reason) intro.appendChild(el("div", "story-detail-text", `Raison M5 : ${d.reason}`));
  body.appendChild(intro);

  const connectionText = (d.connectionIds || [])
    .map(id => (edgeById[id] ? edgeById[id].label : id))
    .join(" → ");
  const dl = el("dl", "kv-grid");
  addKv(dl, "Agent concerné", `${d.agentShort || "—"} (${d.agentId || "—"}) · hop ${d.hop === null || d.hop === undefined ? "—" : d.hop}`);
  addKv(dl, "Connexion responsable", connectionText || "—");
  addKv(dl, "Outil · action", `${d.tool || "—"} · ${d.action || "—"}`);
  addKv(dl, "Ressource demandée", d.requestedResource || "—");
  addKv(dl, "Ressource ciblée", d.resource || "—");
  addKv(dl, "Portée compilée · ressources", (d.scopeResources || []).join(", ") || "non journalisée");
  addKv(dl, "Portée compilée · actions", (d.scopeActions || []).join(", ") || "non journalisée");
  addKv(dl, "Règle déclenchée", d.ruleId && d.ruleId !== "—" ? d.ruleId : "aucune règle R1–R7 (profil sans règles)");
  addKv(dl, "Verdict Gateway", d.outcome || "—");
  addKv(dl, "Horodatage", fmtTime(d.timestamp, true));
  addKv(dl, "Événement de décision", d.eventId || "—");
  addKv(dl, "Source des permissions", d.permissionsSource || "—");
  body.appendChild(dl);

  body.appendChild(el("div", "subhead", "PERMISSIONS DÉTENUES vs MANQUANTES"));
  const perms = el("dl", "kv-grid");
  addChipRow(perms, "Permissions détenues", d.heldPermissions, "ok", "non journalisées");
  addChipRow(perms, "Permissions requises", d.requiredPermissions, "scope", "—");
  addChipRow(
    perms,
    "Permissions manquantes",
    d.missingPermissions,
    "missing",
    d.outcome === "ALLOW" ? "aucune — accès autorisé" : "aucune permission manquante journalisée"
  );
  if (d.outOfScope) {
    addKv(perms, "Accès hors portée", "OUI — la ressource demandée dépasse la portée compilée par M3");
  }
  body.appendChild(perms);

  body.appendChild(el("div", "subhead", "ÉVALUATION DES RÈGLES R1–R7"));
  const rules = el("div", "rules-list");
  (d.rules || []).forEach(rule => {
    const row = el("div", "rule-row");
    row.dataset.status = rule.status || "not_evaluated";
    row.dataset.outcome = d.outcome || "";
    row.appendChild(el("span", "rule-id", rule.id));
    row.appendChild(el("span", "rule-title", rule.title));
    const statusLabel = rule.status === "triggered"
      ? "DÉCLENCHÉE"
      : (rule.status === "passed" ? "ÉVALUÉE · NON DÉCLENCHÉE" : "NON ÉVALUÉE");
    row.appendChild(el("span", "rule-detail", `${statusLabel} — ${rule.detail} — ${rule.description}`));
    rules.appendChild(row);
  });
  body.appendChild(rules);
}

function appendDistCard(body, title, lines) {
  const card = el("div", "dist-card");
  card.appendChild(el("h4", "", title));
  lines.filter(Boolean).forEach((line, index) => {
    const p = el("p", "", line);
    if (index === 0) p.style.color = "#e5d0aa";
    card.appendChild(p);
  });
  body.appendChild(card);
}

function buildDistinction() {
  const body = document.getElementById("distinctionBody");
  if (!body) return;
  body.replaceChildren();
  const pvd = DATA.preventiveVsDetection || {};
  const pre = pvd.preventive || {};
  const det = pvd.detection || {};

  appendDistCard(body, pre.title || "M5 · CONTRÔLE PRÉVENTIF — AVANT EXÉCUTION (MCP GATEWAY)", [
    `Appliqué : ${pre.applied ? "OUI" : "NON"} · Bloquant : ${pre.blocked ? "OUI" : "NON"} · Verdict : ${pre.outcome || "—"}${pre.ruleId && pre.ruleId !== "—" ? ` · Règle ${pre.ruleId}` : ""}`,
    `Horodatage : ${fmtTime(pre.timestamp, true)}`,
    pre.fact || "Aucune décision M5 persistée.",
    pre.justification ? `Justification : ${pre.justification}` : "",
  ]);
  const detTime = det.timestamp !== null && det.timestamp !== undefined ? det.timestamp : det.timestampFallback;
  appendDistCard(body, det.title || "M4 · DÉTECTION — CONSTAT POST-ÉVÉNEMENT (MOTEUR SIGMA)", [
    `Détection persistée : ${det.applied ? "OUI" : "NON"} · ${det.count || 0} alerte(s) · ${det.type || "—"} · sévérité ${det.severity || "—"}${det.blocking ? " · Bloquant : OUI" : ""}`,
    `Horodatage : ${fmtTime(detTime, true)}`,
    det.fact || "Aucune détection M4 persistée.",
    det.justification ? `Justification : ${det.justification}` : "",
  ]);
  body.appendChild(el("div", "dist-note", pvd.distinction || ""));
}

function buildAlerts() {
  const body = document.getElementById("alertsBody");
  const pill = document.getElementById("alertsPill");
  if (!body) return;
  body.replaceChildren();
  const alerts = DATA.alerts || [];
  if (pill) {
    const hasBad = alerts.some(alert => alert.severityTone === "bad");
    pill.textContent = `${alerts.length} ALERTE${alerts.length > 1 ? "S" : ""}`;
    pill.className = `pill tone-${hasBad ? "bad" : (alerts.length ? "warn" : "idle")}`;
  }
  if (!alerts.length) {
    body.appendChild(el("div", "empty-ev",
      "Aucune alerte M4 persistée pour cette mission. Une décision préventive M5 (DENY/REQUIRE_APPROVAL) ne constitue pas une détection M4."));
    return;
  }
  alerts.forEach(alert => {
    const card = el("div", `alert-card sev-${alert.severityTone || "info"}`);
    const head = el("div", "alert-head");
    head.appendChild(el("span", "alert-type", alert.type || "détection"));
    head.appendChild(el("span", `pill tone-${alert.severityTone || "info"}`, alert.severity || "—"));
    head.appendChild(el("span", "alert-time", fmtTime(alert.timestamp, true)));
    card.appendChild(head);
    const dl = el("dl", "kv-grid");
    addKv(dl, "Agent impliqué", `${alert.agentShort || "—"} (${alert.agentId || "—"})`);
    addKv(dl, "Ressource", alert.resource || "—");
    addKv(dl, "Outcome", alert.outcome || "—");
    addKv(dl, "Reason code", alert.reasonCode || "—");
    addKv(dl, "Mission", alert.missionId || "—");
    addKv(dl, "Trace · Span", `${alert.traceId || "—"} · ${alert.spanId || "—"}`);
    addKv(dl, "Event ID", alert.eventId || "—");
    card.appendChild(dl);
    if (alert.sigmaRules && alert.sigmaRules.length) {
      const rules = el("div", "forensic-list");
      alert.sigmaRules.forEach(rule => {
        const parts = [rule.name || "règle"];
        if (rule.level) parts.push(`niveau ${rule.level}`);
        if (rule.owasp && rule.owasp.length) parts.push(`OWASP ${rule.owasp.join(", ")}`);
        if (rule.atlas && rule.atlas.length) parts.push(`ATLAS ${rule.atlas.join(", ")}`);
        rules.appendChild(el("div", `forensic-item ${alert.severityTone || "info"}`, parts.join(" · ")));
      });
      card.appendChild(rules);
    }
    card.appendChild(el("div", "alert-just", `Justification : ${alert.justification || "—"}`));
    body.appendChild(card);
  });
}

function buildCloudtrail() {
  const body = document.getElementById("ctBody");
  const pill = document.getElementById("ctPill");
  if (!body) return;
  body.replaceChildren();
  const events = DATA.cloudtrail || [];
  if (pill) {
    const hasFailure = events.some(ev => ev.result === "FAILURE");
    pill.textContent = `${events.length} ÉVÉNEMENT${events.length > 1 ? "S" : ""}`;
    pill.className = `pill tone-${hasFailure ? "warn" : (events.length ? "ok" : "idle")}`;
  }
  if (!events.length) {
    body.appendChild(el("div", "empty-ev", "Aucun événement CloudTrail persisté pour cette mission."));
    return;
  }
  events.forEach(ev => {
    const card = el("div", `alert-card sev-${ev.resultTone || "info"}`);
    const head = el("div", "alert-head");
    head.appendChild(el("span", "alert-type", ev.eventName || "Event"));
    head.appendChild(el("span", `pill tone-${ev.resultTone || "info"}`, ev.result || "—"));
    head.appendChild(el("span", "alert-time", fmtTime(ev.timestamp, true)));
    card.appendChild(head);
    const dl = el("dl", "kv-grid");
    addKv(dl, "Mission", ev.missionId || "—");
    addKv(dl, "Agent", `${ev.agentShort || "—"} (${ev.agentId || "—"})`);
    addKv(dl, "Ressource consultée", ev.resource || "—");
    addKv(dl, "Ressource demandée", ev.requestedResource || "—");
    addKv(dl, "Action", ev.action || "—");
    addKv(dl, "Résultat accès", ev.result || "—");
    addKv(dl, "Erreur", ev.error || "");
    addKv(dl, "Event ID", ev.eventId || "—");
    addKv(dl, "Trace · Span", `${ev.traceId || "—"} · ${ev.spanId || "—"}`);
    card.appendChild(dl);
    body.appendChild(card);
  });
}

function buildForensic() {
  const grid = document.getElementById("forensicGrid");
  const pill = document.getElementById("forensicChainPill");
  if (!grid) return;
  grid.replaceChildren();
  const f = DATA.forensic || {};
  if (pill) {
    pill.textContent = f.chainStatus || "—";
    pill.className = `pill tone-${f.chainTone || "idle"}`;
  }

  function card(title) {
    const c = el("div", "forensic-card");
    c.appendChild(el("h4", "", title));
    return c;
  }
  function empty(container, text) {
    container.appendChild(el("div", "empty-ev", text));
  }

  // 1. Agent chain, parent-child relations, delegation history
  const chainCard = card("Chaîne d'agents · relations · délégations");
  const chainDl = el("dl", "kv-grid");
  addKv(chainDl, "Statut chaîne", f.chainStatus || "—");
  addKv(chainDl, "Chaînes vérifiées", f.verifiedCount || 0);
  addKv(chainDl, "Chaînes non vérifiées", f.unverifiedCount || 0);
  addKv(chainDl, "Validation délégation", f.delegationValidationPerformed ? "exécutée" : "non exécutée");
  chainCard.appendChild(chainDl);
  if (f.chains && f.chains.length) {
    const list = el("div", "forensic-list");
    f.chains.forEach(chain => {
      const tone = chain.status === "VÉRIFIÉE" ? "ok" : (chain.status === "NON VÉRIFIÉE" ? "bad" : "info");
      const item = el("div", `forensic-item ${tone}`, `${chain.short || "—"} · ${chain.status}`);
      item.title = chain.text || "";
      list.appendChild(item);
    });
    chainCard.appendChild(list);
  } else {
    empty(chainCard, "Aucune chaîne d'agents persistée.");
  }
  chainCard.appendChild(el("div", "subhead", "RELATIONS PARENT-ENFANT (OTEL)"));
  if (f.relations && f.relations.length) {
    const list = el("div", "forensic-list");
    f.relations.forEach(rel => {
      list.appendChild(el("div", "forensic-item info",
        `${rel.childName} (${rel.childAgent}) ← parent ${rel.parentName} (${rel.parentAgent}) · span ${rel.childSpanId} ← ${rel.parentSpanId}`));
    });
    chainCard.appendChild(list);
  } else {
    empty(chainCard, "Aucune relation parent-enfant persistée.");
  }
  chainCard.appendChild(el("div", "subhead", "HISTORIQUE DES DÉLÉGATIONS"));
  if (f.delegationHistory && f.delegationHistory.length) {
    const list = el("div", "forensic-list");
    f.delegationHistory.forEach(item => {
      const parts = [];
      if (item.timestamp !== null && item.timestamp !== undefined) parts.push(fmtTime(item.timestamp, true));
      parts.push(`${item.sourceShort || "—"} → ${item.targetShort || "—"}`);
      parts.push(item.outcome || "—");
      if (item.ruleId) parts.push(item.ruleId);
      if (item.permissions && item.permissions.length) parts.push(`[${item.permissions.join(", ")}]`);
      const tone = item.outcome === "ALLOW" || item.outcome === "ACTIVE" ? "ok" : (item.outcome === "DENY" ? "bad" : "warn");
      list.appendChild(el("div", `forensic-item ${tone}`, parts.join(" · ")));
    });
    chainCard.appendChild(list);
  } else {
    empty(chainCard, "Aucune délégation observée.");
  }
  grid.appendChild(chainCard);

  // 2. Origin of the suspicious action
  const originCard = card("Origine de l'action suspecte");
  if (f.origin) {
    const dl = el("dl", "kv-grid");
    addKv(dl, "Agent", `${f.origin.agentShort || "—"} (${f.origin.agentId || "—"}) · hop ${f.origin.hop === null || f.origin.hop === undefined ? "—" : f.origin.hop}`);
    addKv(dl, "Règle", f.origin.ruleId || "—");
    addKv(dl, "Verdict M5", f.origin.outcome || "—");
    addKv(dl, "Outil · action", `${f.origin.tool || "—"} · ${f.origin.action || "—"}`);
    addKv(dl, "Ressource ciblée", f.origin.resource || "—");
    addKv(dl, "Ressource demandée", f.origin.requestedResource || "—");
    addKv(dl, "Horodatage", fmtTime(f.origin.timestamp, true));
    addKv(dl, "Étape", f.origin.step || "—");
    addKv(dl, "Event ID", f.origin.eventId || "—");
    originCard.appendChild(dl);
    if (f.origin.reason) originCard.appendChild(el("div", "alert-just", `Raison M5 : ${f.origin.reason}`));
  } else {
    empty(originCard, "Aucune décision M5 persistée : l'origine de l'action suspecte n'est pas déterminable.");
  }
  grid.appendChild(originCard);

  // 3. Deviation step (excessive permission / unauthorized access)
  const devCard = card("Étape de déviation · permission excessive ou accès non autorisé");
  if (f.deviation) {
    const dl = el("dl", "kv-grid");
    addKv(dl, "Type de déviation", f.deviation.kind || "—");
    addKv(dl, "Étape exacte", f.deviation.step || "—");
    addKv(dl, "Agent", `${f.deviation.agentShort || "—"} (${f.deviation.agentId || "—"}) · hop ${f.deviation.hop === null || f.deviation.hop === undefined ? "—" : f.deviation.hop}`);
    addKv(dl, "Règle", f.deviation.ruleId || "—");
    addKv(dl, "Verdict", f.deviation.outcome || "—");
    addKv(dl, "Ressource ciblée", f.deviation.resource || "—");
    addKv(dl, "Ressource demandée", f.deviation.requestedResource || "—");
    addChipRow(dl, "Permissions manquantes", f.deviation.missingPermissions, "missing", "aucune");
    addKv(dl, "Horodatage", fmtTime(f.deviation.timestamp, true));
    addKv(dl, "Event ID", f.deviation.eventId || "—");
    devCard.appendChild(dl);
    if (f.deviation.description) devCard.appendChild(el("div", "alert-just", f.deviation.description));
  } else {
    empty(devCard, "Aucune déviation M5 persistée : aucune permission excessive ni accès non autorisé n'a été identifié.");
  }
  grid.appendChild(devCard);

  // 4. Responsible agent + attribution synthesis
  const respCard = card("Agent responsable");
  if (f.responsibleAgent) {
    const dl = el("dl", "kv-grid");
    addKv(dl, "Agent", `${f.responsibleAgent.label || "—"} (${f.responsibleAgent.agentShort || "—"})`);
    addKv(dl, "Agent ID", f.responsibleAgent.agentId || "—");
    addKv(dl, "Hop", f.responsibleAgent.hop === null || f.responsibleAgent.hop === undefined ? "—" : f.responsibleAgent.hop);
    addKv(dl, "Base", f.responsibleAgent.basis || "—");
    addKv(dl, "Depuis", fmtTime(f.responsibleAgent.since, true));
    addKv(dl, "Raison", f.responsibleAgent.reason || "—");
    respCard.appendChild(dl);
  } else {
    empty(respCard, "Les données disponibles ne permettent pas d'identifier un agent responsable.");
  }
  if (f.attributionFact || f.attributionJustification || f.attributionOutcome) {
    respCard.appendChild(el("div", "subhead", "SYNTHÈSE ATTRIBUTION M6"));
    [f.attributionFact, f.attributionJustification, f.attributionOutcome].filter(Boolean).forEach(text => {
      respCard.appendChild(el("div", "alert-just", text));
    });
  }
  grid.appendChild(respCard);

  // 5. Security rules involved
  const rulesCard = card("Règles de sécurité impliquées (R1–R7)");
  if (f.rulesInvolved && f.rulesInvolved.length) {
    const list = el("div", "forensic-list");
    f.rulesInvolved.forEach(rule => {
      const tone = rule.status === "triggered" ? "bad" : "ok";
      const statusLabel = rule.status === "triggered" ? "DÉCLENCHÉE" : "ÉVALUÉE · OK";
      list.appendChild(el("div", `forensic-item ${tone}`, `${rule.id} · ${rule.title} · ${statusLabel} — ${rule.detail}`));
    });
    rulesCard.appendChild(list);
  } else {
    empty(rulesCard, "Aucune règle R1–R7 évaluée pour cette mission.");
  }
  grid.appendChild(rulesCard);

  // 6. Correlated evidence
  const evCard = card("Preuves corrélées");
  const counts = f.evidenceCounts || {};
  const evDl = el("dl", "kv-grid");
  addKv(evDl, "Spans OTel", counts.spans || 0);
  addKv(evDl, "Décisions M5", counts.decisions || 0);
  addKv(evDl, "Détections M4", counts.detections || 0);
  addKv(evDl, "Événements CloudTrail", counts.cloudtrail || 0);
  addKv(evDl, "Approbations", counts.approvals || 0);
  addKv(evDl, "Corrélations M6", counts.correlations || 0);
  addKv(evDl, "Éléments de preuve", counts.evidenceItems || 0);
  evCard.appendChild(evDl);
  evCard.appendChild(el("div", "subhead", "CORRÉLATIONS CLOUDTRAIL ↔ TRACES"));
  if (f.correlations && f.correlations.length) {
    const list = el("div", "forensic-list");
    f.correlations.forEach(corr => {
      const tone = corr.accessStatus === "FAILURE" ? "warn" : "info";
      list.appendChild(el("div", `forensic-item ${tone}`,
        `${fmtTime(corr.timestamp, true)} · ${corr.eventName} · ${corr.agentShort} · ${corr.accessStatus} · trace ${corr.traceId} / span ${corr.spanId} / event ${corr.eventId}`));
    });
    evCard.appendChild(list);
  } else {
    empty(evCard, "Aucune corrélation CloudTrail–trace persistée.");
  }
  grid.appendChild(evCard);

  // Three SOC questions
  const answers = document.getElementById("socAnswers");
  if (answers) {
    answers.replaceChildren();
    (f.questions || []).forEach((item, index) => {
      const answer = el("div", "soc-answer");
      answer.appendChild(el("div", "soc-question", `Q${index + 1} · ${item.question || ""}`));
      answer.appendChild(el("div", "soc-answer-text", item.answer || "—"));
      answers.appendChild(answer);
    });
  }
}

// ---------- Init ----------
function init() {
  initTimeline();
  cursor = 0;
  applyCursor({ flash: false });

  let defaultTarget = DATA.nodes.find(n => n.responsible) || DATA.nodes.find(n => n.evidence && n.evidence.length);
  if (!defaultTarget && DATA.missionId) defaultTarget = DATA.nodes.find(n => n.id === "m1");
  if (defaultTarget) selectTarget("node", defaultTarget.id, false);

  if (DATA.autoplay && DATA.events.length) {
    setTimeout(() => { if (!playing && cursor === 0) startPlayback(); }, 650);
  }
}

init();
</script>
</body>
</html>
"""
