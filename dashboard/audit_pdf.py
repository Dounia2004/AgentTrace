"""Audit journal PDF for one persisted mission (built from persisted evidence)."""

import io
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape as _xml_escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as pdf_canvas
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

_FONT_DIR = Path(__file__).resolve().parent / "assets" / "fonts"
_FONT_FILES = {
    "AT-Sans": "DejaVuSans.ttf",
    "AT-Sans-Bold": "DejaVuSans-Bold.ttf",
    "AT-Mono": "DejaVuSansMono.ttf",
    "AT-Mono-Bold": "DejaVuSansMono-Bold.ttf",
}


def _register_fonts():
    try:
        for name, filename in _FONT_FILES.items():
            path = _FONT_DIR / filename
            if not path.is_file():
                raise FileNotFoundError(str(path))
            pdfmetrics.registerFont(TTFont(name, str(path)))
        pdfmetrics.registerFontFamily(
            "AT-Sans",
            normal="AT-Sans",
            bold="AT-Sans-Bold",
            italic="AT-Sans",
            boldItalic="AT-Sans-Bold",
        )
        pdfmetrics.registerFontFamily(
            "AT-Mono",
            normal="AT-Mono",
            bold="AT-Mono-Bold",
            italic="AT-Mono",
            boldItalic="AT-Mono-Bold",
        )
        return "AT-Sans", "AT-Sans-Bold", "AT-Mono", "AT-Mono-Bold"
    except Exception:
        return "Helvetica", "Helvetica-Bold", "Courier", "Courier-Bold"


FONT_SANS, FONT_BOLD, FONT_MONO, FONT_MONO_BOLD = _register_fonts()

PAGE_W, PAGE_H = A4
MARGIN_X = 36
MARGIN_TOP = 48
MARGIN_BOTTOM = 46
CONTENT_W = PAGE_W - 2 * MARGIN_X

INK = colors.HexColor("#0f172a")
INK_SOFT = colors.HexColor("#334155")
MUTED = colors.HexColor("#64748b")
LINE = colors.HexColor("#cbd5e1")
HAIRLINE = colors.HexColor("#e2e8f0")
PANEL = colors.HexColor("#f8fafc")
AMBER = colors.HexColor("#b45309")
WHITE = colors.white

_TONES = ("ok", "bad", "warn", "info", "idle")
_TONE_HEX = {
    "ok": ("#146c43", "#e6f4ec", "#1f9d63"),
    "bad": ("#a61b1b", "#fdecec", "#c0392b"),
    "warn": ("#8a5300", "#fdf3e1", "#c77c14"),
    "info": ("#1a4f8b", "#e8f1fb", "#3a7bd5"),
    "idle": ("#475467", "#eef1f4", "#98a2b3"),
}

_AUDIT_KIND_LABELS = {
    "registry": "M1",
    "span": "OTEL",
    "approval": "M3",
    "decision": "M5",
    "cloudtrail": "CLOUDTRAIL",
    "correlation": "CORRÉLATION",
    "detection": "M4",
    "chain": "M2",
    "alert": "M4",
}


def _dict(value):
    return value if isinstance(value, dict) else {}


def _str(value, default=""):
    if value is None:
        return default
    text = str(value).strip()
    return text if text else default


def _int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _upper(value):
    return _str(value).upper()


def _esc(value, default="—"):
    text = _str(value, default)
    return _xml_escape(text).replace("\n", "<br/>")


def _tone(value, default="idle"):
    tone = _str(value, default)
    if tone == "active":
        return "info"
    return tone if tone in _TONES else default


def _chip(text, tone):
    fg, bg, _bar = _TONE_HEX[_tone(tone)]
    safe = _xml_escape(str(text)).replace(" ", "&#160;")
    return (
        f'<font backcolor="{bg}" color="{fg}">'
        f"<b>&#160;{safe}&#160;</b></font>"
    )


def _to_datetime(value):
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return None


def _clock(value, with_date=False):
    if value is None or value == "":
        return "—"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        number = float(value)
        if abs(number) > 1e17:
            number /= 1e6
        elif abs(number) > 1e14:
            number /= 1e3
        try:
            parsed = datetime.fromtimestamp(number / 1000.0, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return "—"
    else:
        parsed = _to_datetime(value)
        if parsed is None:
            return "—"
    pattern = "%Y-%m-%d %H:%M:%S.%f" if with_date else "%H:%M:%S.%f"
    return parsed.strftime(pattern)[:-3]


def _agent(value):
    text = _str(value)
    if not text:
        return "—"
    if text.startswith("agent:"):
        text = text[6:]
    return text[:8] + ("…" if len(text) > 8 else "")


def _items(container, key):
    value = _dict(container).get(key)
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _finding(badge, title, tone="bad", lines=None, ids=None):
    return {
        "badge": _str(badge),
        "title": _str(title),
        "tone": _tone(tone, "bad"),
        "lines": [_str(line) for line in (lines or []) if _str(line)],
        "ids": [_str(item) for item in (ids or []) if _str(item)],
    }


def _evidence_item(badge=None, title="", tone="idle", mono_title=False,
                   meta=None, note=""):
    badge_data = None
    if badge is not None:
        badge_data = {"text": _str(badge), "tone": _tone(tone)}
    return {
        "badge": badge_data,
        "title": _str(title),
        "titleMono": bool(mono_title),
        "meta": [_str(line) for line in (meta or []) if _str(line)],
        "note": _str(note),
    }


def _evidence_block(title, items, empty_text):
    return {
        "title": title,
        "count": len(items),
        "items": items,
        "empty": empty_text,
    }


def _timeline_events(pano):
    events = [
        item for item in (pano.get("events") or []) if isinstance(item, dict)
    ]
    events = sorted(
        events,
        key=lambda item: (_int(item.get("ts"), 0), _int(item.get("order"), 0)),
    )
    result = []
    for event in events:
        kind = _str(event.get("kind"))
        result.append({
            "time": _clock(event.get("ts")),
            "kindLabel": _AUDIT_KIND_LABELS.get(kind, _upper(kind) or "ÉVÉNEMENT"),
            "tone": _tone(event.get("tone"), "info"),
            "title": _str(event.get("title"), "—"),
            "detail": _str(event.get("detail")),
        })
    return result


def _findings(pano, fo, forensic, detections, decisions):
    findings = []
    alert_event_ids = set()
    alerts = [
        item for item in (pano.get("alerts") or []) if isinstance(item, dict)
    ]
    for alert in alerts:
        event_id = _str(alert.get("eventId")) or _str(alert.get("event_id"))
        if event_id:
            alert_event_ids.add(event_id)
        severity = _upper(alert.get("severity")) or "—"
        tone = (
            "bad" if severity in ("HIGH", "CRITICAL")
            else ("warn" if severity in ("MEDIUM", "LOW") else "info")
        )
        sigma_rules = [
            item for item in (alert.get("sigmaRules") or [])
            if isinstance(item, dict)
        ]
        sigma_names = ", ".join(
            _str(item.get("title")) or _str(item.get("name"))
            for item in sigma_rules
            if _str(item.get("title")) or _str(item.get("name"))
        )
        lines = [
            "Ressource : {} · Agent : {} · Résultat : {} · Motif : {}".format(
                _str(alert.get("resource"), "—"),
                _str(alert.get("agentShort"), "—"),
                _str(alert.get("outcome"), "—"),
                _str(alert.get("reasonCode"), "—"),
            )
        ]
        if sigma_names:
            lines.append(f"Règle Sigma : {sigma_names}")
        ids = []
        if event_id:
            ids.append(f"event_id {event_id}")
        trace_id = _str(alert.get("traceId"))
        if trace_id:
            ids.append(f"trace {trace_id}")
        span_id = _str(alert.get("spanId"))
        if span_id:
            ids.append(f"span {span_id}")
        findings.append(_finding(
            f"DÉTECTION M4 · {severity}",
            _str(alert.get("type"), "Détection"),
            tone,
            lines,
            ids,
        ))
    for detection in detections:
        event_id = _str(detection.get("event_id"))
        if event_id and event_id in alert_event_ids:
            continue
        findings.append(_finding(
            "DÉTECTION M4",
            _str(detection.get("event_type"), "Détection"),
            "bad",
            [
                "Ressource : {} · Agent : {} · Résultat : {} · Motif : {}".format(
                    _str(detection.get("resource"), "—"),
                    _agent(detection.get("agent_id")),
                    _str(detection.get("event_outcome"), "—"),
                    _str(detection.get("reason_code"), "—"),
                )
            ],
            [f"event_id {event_id}" if event_id else ""],
        ))
    deviation = _dict(fo.get("deviation"))
    if deviation:
        missing = ", ".join(
            _str(item)
            for item in (deviation.get("missingPermissions") or [])
            if _str(item)
        )
        dev_lines = [
            _str(deviation.get("description"), "Écart détecté par M6."),
            "Ressource visée : {} · Portée déclarée : {}".format(
                _str(deviation.get("resource"), "—"),
                _str(deviation.get("requestedResource"), "—"),
            ),
            "Décision {} · règle {}".format(
                _str(deviation.get("outcome"), "—"),
                _str(deviation.get("ruleId"), "—"),
            ),
        ]
        if missing:
            dev_lines.append(f"Permissions manquantes : {missing}")
        findings.append(_finding(
            "ÉCART D'INTENTION",
            _str(deviation.get("kind"), "Écart d'intention"),
            "bad",
            dev_lines,
            [
                f"agent {_agent(deviation.get('agentId'))}",
                (
                    f"event_id {_str(deviation.get('eventId'))}"
                    if _str(deviation.get("eventId")) else ""
                ),
            ],
        ))
    for decision_item in decisions:
        item_outcome = _upper(decision_item.get("outcome"))
        if item_outcome not in ("DENY", "REQUIRE_APPROVAL"):
            continue
        item_tone = "bad" if item_outcome == "DENY" else "warn"
        findings.append(_finding(
            f"DÉCISION M5 · {item_outcome}",
            "{} sur {}".format(
                _str(decision_item.get("tool"), "outil"),
                _str(decision_item.get("resource"), "ressource"),
            ),
            item_tone,
            [
                "{} {} → {}".format(
                    _str(decision_item.get("tool"), "—"),
                    _str(decision_item.get("action")),
                    _str(decision_item.get("resource"), "—"),
                ).strip(),
                "Règle {} · {}".format(
                    _str(decision_item.get("rule_id"), "—"),
                    _str(decision_item.get("reason"), "—"),
                ),
                "Agent {} · {}".format(
                    _agent(decision_item.get("agent_id")),
                    _clock(decision_item.get("timestamp")),
                ),
            ],
            [
                (
                    f"event_id {_str(decision_item.get('event_id'))}"
                    if _str(decision_item.get("event_id")) else ""
                )
            ],
        ))
    for rule in [
        item for item in (fo.get("rulesInvolved") or []) if isinstance(item, dict)
    ]:
        if _str(rule.get("status")) != "triggered":
            continue
        findings.append(_finding(
            f"RÈGLE {_str(rule.get('id'), '—')} DÉCLENCHÉE",
            _str(rule.get("title"), "Règle déclenchée"),
            "warn",
            [_str(rule.get("detail"), "—")],
            [],
        ))
    chain_status = _str(fo.get("chainStatus"), "—")
    unverified_count = _int(fo.get("unverifiedCount"))
    if unverified_count or "NON VÉRIFIÉE" in chain_status.upper():
        findings.append(_finding(
            "CHAÎNE M2 NON VÉRIFIÉE",
            f"{unverified_count} chaîne(s) non vérifiée(s)",
            "warn",
            [
                "Une ou plusieurs chaînes d'agents ne correspondent pas "
                "au graphe de délégation persisté."
            ],
            [],
        ))
    incidents = _items(forensic, "incidents")
    for incident in incidents:
        findings.append(_finding(
            "INCIDENT",
            _str(incident.get("incident_type"), "Incident"),
            "bad",
            [
                "Accès {} sur {} (demandé : {})".format(
                    _str(incident.get("access_status"), "—"),
                    _str(incident.get("accessed_resource"), "—"),
                    _str(incident.get("requested_resource"), "—"),
                ),
                "Attribution {} · hop {} · chaîne vérifiée : {}".format(
                    _str(incident.get("attribution_status"), "—"),
                    _str(incident.get("hop_index"), "—"),
                    _str(incident.get("delegation_chain_verified"), "—"),
                ),
            ],
            [
                (
                    f"event_id {_str(incident.get('event_id'))}"
                    if _str(incident.get("event_id")) else ""
                ),
                (
                    f"trace {_str(incident.get('trace_id'))}"
                    if _str(incident.get("trace_id")) else ""
                ),
                (
                    f"span {_str(incident.get('span_id'))}"
                    if _str(incident.get("span_id")) else ""
                ),
            ],
        ))
    return findings


def _agent_section_data(fo):
    responsible = _dict(fo.get("responsibleAgent"))
    responsible_data = None
    if responsible:
        label = _str(responsible.get("label"), "AGENT")
        short = (
            _str(responsible.get("agentShort"))
            or _agent(responsible.get("agentId"))
        )
        responsible_data = {
            "label": label,
            "agentShort": short,
            "agentId": _str(responsible.get("agentId"), "—"),
            "hop": _int(responsible.get("hop")),
            "basis": _str(responsible.get("basis"), "—"),
            "reason": _str(responsible.get("reason"), "—"),
            "since": _clock(responsible.get("since")),
            "badge": f"RESPONSABLE · {label} ({short})",
        }
    attribution = []
    if _str(fo.get("attributionFact")):
        attribution.append(("Fait", _str(fo.get("attributionFact"))))
    if _str(fo.get("attributionJustification")):
        attribution.append((
            "Justification", _str(fo.get("attributionJustification"))
        ))
    if _str(fo.get("attributionOutcome")):
        attribution.append(("Conclusion", _str(fo.get("attributionOutcome"))))
    origin = []
    raw_origin = _dict(fo.get("origin"))
    if raw_origin:
        origin.append(("Étape", _str(raw_origin.get("step"), "—")))
        action_bits = " ".join(
            bit for bit in (
                _str(raw_origin.get("tool")),
                _str(raw_origin.get("action")),
            ) if bit
        )
        origin.append((
            "Action",
            "{} → {}".format(
                action_bits or "—",
                _str(raw_origin.get("resource"), "—"),
            ),
        ))
        if _str(raw_origin.get("requestedResource")):
            origin.append((
                "Portée déclarée", _str(raw_origin.get("requestedResource"))
            ))
        origin.append((
            "Agent · hop",
            "{} · hop {}".format(
                _str(raw_origin.get("agentShort"), "—"),
                _int(raw_origin.get("hop")),
            ),
        ))
        origin.append((
            "Décision",
            "{} · règle {} · {}".format(
                _str(raw_origin.get("outcome"), "—"),
                _str(raw_origin.get("ruleId"), "—"),
                _clock(raw_origin.get("timestamp")),
            ),
        ))
        if _str(raw_origin.get("reason")):
            origin.append(("Raison", _str(raw_origin.get("reason"))))
        if _str(raw_origin.get("eventId")):
            origin.append(("Événement M5", _str(raw_origin.get("eventId"))))
    return {
        "responsible": responsible_data,
        "badge": (
            responsible_data["badge"] if responsible_data
            else "AUCUN RESPONSABLE IDENTIFIÉ"
        ),
        "badgeTone": "bad" if responsible_data else "idle",
        "attribution": attribution,
        "origin": origin,
    }


def _evidence_data(forensic, approvals, detections):
    spans = _items(forensic, "spans")
    decisions = _items(forensic, "decisions")
    cloudtrail = _items(forensic, "cloudtrail_events")
    correlations = _items(forensic, "correlations")
    incidents = _items(forensic, "incidents")

    span_items = []
    for span in spans:
        span_items.append(_evidence_item(
            None,
            _str(span.get("name"), "span"),
            mono_title=True,
            meta=[
                "span {} · trace {} · agent {} · {} → {}".format(
                    _str(span.get("span_id"), "—"),
                    _str(span.get("trace_id"), "—"),
                    _agent(span.get("agent_id")),
                    _clock(span.get("start_time")),
                    _clock(span.get("end_time")),
                )
            ],
        ))

    decision_items = []
    for decision_item in decisions:
        item_outcome = _upper(decision_item.get("outcome")) or "—"
        item_tone = {
            "ALLOW": "ok", "DENY": "bad", "REQUIRE_APPROVAL": "warn",
        }.get(item_outcome, "idle")
        rule = _str(decision_item.get("rule_id"))
        action_bits = " ".join(
            bit for bit in (
                _str(decision_item.get("tool")),
                _str(decision_item.get("action")),
            ) if bit
        )
        title = "{} → {}".format(
            action_bits or "—", _str(decision_item.get("resource"), "—")
        )
        if rule:
            title += f" · règle {rule}"
        decision_items.append(_evidence_item(
            item_outcome,
            title,
            tone=item_tone,
            mono_title=True,
            meta=[
                "event_id {} · agent {} · {}".format(
                    _str(decision_item.get("event_id"), "—"),
                    _agent(decision_item.get("agent_id")),
                    _clock(decision_item.get("timestamp")),
                )
            ],
            note=_str(decision_item.get("reason")),
        ))

    detection_items = []
    for detection in detections:
        detection_items.append(_evidence_item(
            _str(detection.get("event_type"), "détection"),
            "{} · {}".format(
                _str(detection.get("event_outcome"), "—"),
                _str(detection.get("reason_code"), "—"),
            ),
            tone="bad",
            mono_title=True,
            meta=[
                "ressource {} · agent {} · event_id {} · {}".format(
                    _str(detection.get("resource"), "—"),
                    _agent(detection.get("agent_id")),
                    _str(detection.get("event_id"), "—"),
                    _clock(detection.get("timestamp")),
                )
            ],
        ))

    cloudtrail_items = []
    for event in cloudtrail:
        event_id = _str(event.get("eventID"))
        context = _dict(_dict(event.get("additionalEventData")).get("AgentTrace"))
        access_status = _str(context.get("accessStatus"))
        if not access_status:
            for correlation in correlations:
                if _str(correlation.get("event_id")) == event_id:
                    access_status = _str(correlation.get("access_status"))
                    break
        accessed = _str(context.get("accessedResource"))
        requested = _str(context.get("requestedResource"))
        principal = _str(_dict(event.get("userIdentity")).get("principalId"))
        status_text = access_status or "—"
        status_tone = (
            "ok" if status_text == "SUCCESS"
            else ("bad" if status_text == "FAILURE" else "idle")
        )
        meta = []
        if accessed or requested:
            meta.append(
                "accédé : {} · demandé : {}".format(
                    accessed or "—", requested or "—"
                )
            )
        meta_parts = []
        if event_id:
            meta_parts.append(f"eventID {event_id}")
        if principal:
            meta_parts.append(f"principal {principal}")
        if _str(event.get("eventTime")):
            meta_parts.append(_clock(event.get("eventTime")))
        if _str(event.get("sourceIPAddress")):
            meta_parts.append(f"sourceIP {_str(event.get('sourceIPAddress'))}")
        if meta_parts:
            meta.append(" · ".join(meta_parts))
        cloudtrail_items.append(_evidence_item(
            status_text,
            _str(event.get("eventName"), "événement"),
            tone=status_tone,
            mono_title=True,
            meta=meta,
        ))

    correlation_items = []
    for correlation in correlations:
        status_value = _str(correlation.get("accessStatus"), "—")
        status_tone = (
            "ok" if status_value == "SUCCESS"
            else ("bad" if status_value == "FAILURE" else "idle")
        )
        correlation_items.append(_evidence_item(
            status_value,
            "{} · {}".format(
                _str(correlation.get("eventName"), "événement"),
                _str(correlation.get("agentShort"), "—"),
            ),
            tone=status_tone,
            mono_title=True,
            meta=[
                "trace {} · span {} · event_id {} · {}".format(
                    _str(correlation.get("traceId"), "—"),
                    _str(correlation.get("spanId"), "—"),
                    _str(correlation.get("eventId"), "—"),
                    _clock(correlation.get("timestamp")),
                )
            ],
        ))

    approval_items = []
    for approval in approvals:
        status_value = _upper(approval.get("status")) or "—"
        status_tone = {
            "APPROVED": "ok", "REJECTED": "bad", "PENDING": "warn",
        }.get(status_value, "idle")
        action_bits = " ".join(
            bit for bit in (
                _str(approval.get("tool")),
                _str(approval.get("action")),
            ) if bit
        )
        reviewer = _str(approval.get("reviewer_id"))
        resolved_line = "demandé le {} · résolu le {}".format(
            _clock(approval.get("created_at")),
            _clock(approval.get("resolved_at")),
        )
        if reviewer:
            resolved_line += f" · reviewer {reviewer}"
        approval_items.append(_evidence_item(
            status_value,
            _str(approval.get("user_request"), "demande"),
            tone=status_tone,
            meta=[
                "approval_id {} · outil {} → {}".format(
                    _str(approval.get("approval_id"), "—"),
                    action_bits or "—",
                    _str(approval.get("resource"), "—"),
                ),
                resolved_line,
            ],
            note=_str(approval.get("reason")),
        ))

    incident_items = []
    for incident in incidents:
        incident_items.append(_evidence_item(
            _str(incident.get("access_status"), "—"),
            _str(incident.get("incident_type"), "incident"),
            tone="bad",
            meta=[
                "accédé {} · demandé {} · attribution {} · hop {}".format(
                    _str(incident.get("accessed_resource"), "—"),
                    _str(incident.get("requested_resource"), "—"),
                    _str(incident.get("attribution_status"), "—"),
                    _str(incident.get("hop_index"), "—"),
                ),
                "event_id {} · trace {} · span {}".format(
                    _str(incident.get("event_id"), "—"),
                    _str(incident.get("trace_id"), "—"),
                    _str(incident.get("span_id"), "—"),
                ),
            ],
        ))

    blocks = [
        _evidence_block(
            "Spans OTEL", span_items, "Aucun span OTEL persisté."
        ),
        _evidence_block(
            "Décisions M5", decision_items, "Aucune décision M5 persistée."
        ),
        _evidence_block(
            "Détections M4", detection_items, "Aucune détection M4 persistée."
        ),
        _evidence_block(
            "CloudTrail", cloudtrail_items, "Aucun événement CloudTrail persisté."
        ),
        _evidence_block(
            "Corrélations trace ↔ CloudTrail", correlation_items,
            "Aucune corrélation persistée.",
        ),
        _evidence_block(
            "Approbations M3", approval_items,
            "Aucune approbation persistée pour cette mission.",
        ),
        _evidence_block(
            "Incidents", incident_items,
            "Aucun incident persisté pour cette mission.",
        ),
    ]
    counts = [
        {"label": "Spans OTEL", "count": len(spans), "tone": "info"},
        {"label": "Décisions M5", "count": len(decisions), "tone": "info"},
        {
            "label": "Détections M4", "count": len(detections),
            "tone": "warn" if detections else "idle",
        },
        {"label": "CloudTrail", "count": len(cloudtrail), "tone": "info"},
        {"label": "Corrélations", "count": len(correlations), "tone": "info"},
        {"label": "Approbations M3", "count": len(approvals), "tone": "info"},
        {
            "label": "Incidents", "count": len(incidents),
            "tone": "bad" if incidents else "idle",
        },
    ]
    total = (
        len(spans) + len(decisions) + len(detections) + len(cloudtrail)
        + len(correlations) + len(approvals) + len(incidents)
    )
    return {"counts": counts, "blocks": blocks, "total": total}


def build_audit_report_data(panorama_data, forensic=None, approvals=None):
    """Build the structured A-to-Z audit report (without delegation chain)."""
    pano = _dict(panorama_data)
    forensic = _dict(forensic)
    mission_id = _str(pano.get("missionId")) or _str(forensic.get("mission_id"))
    if not mission_id:
        return {}

    mission = _dict(pano.get("mission"))
    fo = _dict(pano.get("forensic"))
    decisions = _items(forensic, "decisions")
    detections = _items(forensic, "detections")
    approvals = [
        item for item in (approvals or [])
        if isinstance(item, dict) and _str(item.get("mission_id")) == mission_id
    ]

    scenario = _str(pano.get("scenario")) or _str(mission.get("scenario"), "—")
    mode = _str(pano.get("mode")) or _str(mission.get("profile"), "—")
    status = _str(mission.get("status"), "—")
    outcome = _str(mission.get("outcome"), "—")
    outcome_tone = _tone(mission.get("outcomeTone"))
    risk = _str(mission.get("risk"), "—")
    risk_tone = _tone(mission.get("riskTone"))

    decision = _dict(pano.get("decision"))
    decision_outcome = _upper(decision.get("outcome")) or "—"
    decision_tone = {
        "DENY": "bad", "REQUIRE_APPROVAL": "warn", "ALLOW": "ok",
    }.get(decision_outcome, "info")
    decision_data = {
        "present": bool(decision.get("present")),
        "outcome": decision_outcome,
        "tone": decision_tone,
        "rule": _str(decision.get("ruleId"), "—"),
        "meaning": _str(decision.get("meaning"), "—"),
        "reason": _str(decision.get("reason")),
    }

    timeline_events = _timeline_events(pano)
    findings = _findings(pano, fo, forensic, detections, decisions)
    agent_data = _agent_section_data(fo)
    evidence_data = _evidence_data(forensic, approvals, detections)

    sections = [
        {
            "id": "timeline",
            "number": "01",
            "title": "TIMELINE",
            "badge": f"{len(timeline_events)} événement(s)",
            "badgeTone": "info",
            "kind": "timeline",
            "events": timeline_events,
            "empty": "Aucun événement horodaté persisté pour cette mission.",
        },
        {
            "id": "anomalies",
            "number": "02",
            "title": "ANOMALIES",
            "badge": (
                f"{len(findings)} constat(s)" if findings else "AUCUNE"
            ),
            "badgeTone": "bad" if findings else "idle",
            "kind": "findings",
            "findings": findings,
            "empty": (
                "Aucune anomalie persistée : aucune détection M4, aucune règle "
                "déclenchée, aucune chaîne non vérifiée, aucun incident, aucune "
                "décision non autorisée."
            ),
        },
        {
            "id": "agent",
            "number": "03",
            "title": "AGENT RESPONSABLE",
            "badge": agent_data["badge"],
            "badgeTone": agent_data["badgeTone"],
            "kind": "agent",
            "responsible": agent_data["responsible"],
            "attribution": agent_data["attribution"],
            "origin": agent_data["origin"],
            "empty": "Aucun agent responsable identifié par M6 pour cette mission.",
        },
        {
            "id": "preuves",
            "number": "04",
            "title": "PREUVES",
            "badge": f"{evidence_data['total']} élément(s)",
            "badgeTone": "info",
            "kind": "evidence",
            "counts": evidence_data["counts"],
            "blocks": evidence_data["blocks"],
        },
    ]

    return {
        "missionId": mission_id,
        "scenario": scenario,
        "mode": mode,
        "status": status,
        "outcome": outcome,
        "outcomeTone": outcome_tone,
        "risk": risk,
        "riskTone": risk_tone,
        "evidenceCount": _int(pano.get("evidenceCount")),
        "windowStart": _clock(pano.get("windowStart")),
        "windowEnd": _clock(pano.get("windowEnd")),
        "chips": [
            (f"Statut · {status}", "idle"),
            (f"Résultat · {outcome}", outcome_tone),
            (f"Risque · {risk}", risk_tone),
            (f"{_int(pano.get('evidenceCount'))} preuve(s)", "info"),
        ],
        "decision": decision_data,
        "sections": sections,
    }


def _styles():
    return {
        "eyebrow": ParagraphStyle(
            "eyebrow", fontName=FONT_MONO_BOLD, fontSize=8.4, leading=11.5,
            textColor=colors.HexColor("#f5b64c"),
        ),
        "bannerTitle": ParagraphStyle(
            "bannerTitle", fontName=FONT_BOLD, fontSize=18.0, leading=22.5,
            textColor=WHITE, spaceBefore=4, spaceAfter=2,
        ),
        "bannerChips": ParagraphStyle(
            "bannerChips", fontName=FONT_SANS, fontSize=8.0, leading=17.5,
            textColor=WHITE,
        ),
        "bannerMeta": ParagraphStyle(
            "bannerMeta", fontName=FONT_MONO, fontSize=7.8, leading=10.5,
            textColor=colors.HexColor("#cbd5e1"),
        ),
        "sectionTitle": ParagraphStyle(
            "sectionTitle", fontName=FONT_BOLD, fontSize=13.2, leading=16.5,
            textColor=INK,
        ),
        "sectionBadge": ParagraphStyle(
            "sectionBadge", fontName=FONT_SANS, fontSize=8.4, leading=11,
            textColor=INK,
        ),
        "sectionBadgeRight": ParagraphStyle(
            "sectionBadgeRight", fontName=FONT_SANS, fontSize=8.4, leading=11,
            textColor=INK, alignment=TA_RIGHT,
        ),
        "itemBody": ParagraphStyle(
            "itemBody", fontName=FONT_SANS, fontSize=9.5, leading=12.9,
            textColor=INK_SOFT,
        ),
        "itemTitle": ParagraphStyle(
            "itemTitle", fontName=FONT_BOLD, fontSize=10.2, leading=13.2,
            textColor=INK,
        ),
        "timeCol": ParagraphStyle(
            "timeCol", fontName=FONT_MONO, fontSize=8.1, leading=11.0,
            textColor=MUTED,
        ),
        "muted": ParagraphStyle(
            "muted", fontName=FONT_SANS, fontSize=8.8, leading=12,
            textColor=MUTED,
        ),
        "monoMuted": ParagraphStyle(
            "monoMuted", fontName=FONT_MONO, fontSize=8.3, leading=11.0,
            textColor=MUTED,
        ),
        "empty": ParagraphStyle(
            "empty", fontName=FONT_SANS, fontSize=9.0, leading=12.2,
            textColor=MUTED, spaceBefore=2, spaceAfter=2,
        ),
        "subhead": ParagraphStyle(
            "subhead", fontName=FONT_MONO_BOLD, fontSize=8.6, leading=11.5,
            textColor=colors.HexColor("#475569"), spaceBefore=10,
            spaceAfter=4, keepWithNext=1,
        ),
        "agentName": ParagraphStyle(
            "agentName", fontName=FONT_BOLD, fontSize=14.5, leading=18,
            textColor=INK,
        ),
        "agentBadges": ParagraphStyle(
            "agentBadges", fontName=FONT_SANS, fontSize=8.4, leading=18,
            textColor=INK,
        ),
        "chipsWrap": ParagraphStyle(
            "chipsWrap", fontName=FONT_SANS, fontSize=8.4, leading=17.5,
            textColor=INK,
        ),
        "kvLabel": ParagraphStyle(
            "kvLabel", fontName=FONT_MONO_BOLD, fontSize=7.6, leading=10.4,
            textColor=MUTED,
        ),
        "kvValue": ParagraphStyle(
            "kvValue", fontName=FONT_SANS, fontSize=9.4, leading=12.6,
            textColor=INK_SOFT,
        ),
    }

def _banner(data, st):
    chips_html = "&#160;&#160;".join(
        _chip(label, tone) for label, tone in data["chips"]
    )
    cells = [
        Paragraph(
            "JOURNAL D'AUDIT · RAPPORT DÉTAILLÉ DE L'ATTAQUE DE A À Z",
            st["eyebrow"],
        ),
        Paragraph(
            f"Mission {_esc(data['missionId'])}&#160;· "
            f"{_esc(data['scenario'])}&#160;· Profil&#160;{_esc(data['mode'])}",
            st["bannerTitle"],
        ),
        Spacer(1, 4),
        Paragraph(chips_html, st["bannerChips"]),
        Spacer(1, 3),
        Paragraph(
            "Fenêtre persistée : {} → {} UTC".format(
                _esc(data["windowStart"]), _esc(data["windowEnd"])
            ),
            st["bannerMeta"],
        ),
    ]
    table = Table([[cells]], colWidths=[CONTENT_W])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), INK),
        ("LEFTPADDING", (0, 0), (-1, -1), 20),
        ("RIGHTPADDING", (0, 0), (-1, -1), 20),
        ("TOPPADDING", (0, 0), (-1, -1), 16),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 13),
        ("LINEBELOW", (0, 0), (-1, -1), 2.8, AMBER),
    ]))
    return table


def _decision_band(data, st):
    decision = data["decision"]
    if not decision["present"]:
        return Spacer(1, 0)
    _fg, _bg, bar = _TONE_HEX[decision["tone"]]
    cells = [Paragraph(
        "{}&#160;&#160;<b>Règle {}</b> — {}".format(
            _chip(f"M5 · {decision['outcome']}", decision["tone"]),
            _esc(decision["rule"]),
            _esc(decision["meaning"]),
        ),
        st["itemBody"],
    )]
    if decision["reason"]:
        cells.append(Spacer(1, 3))
        cells.append(Paragraph(_esc(decision["reason"]), st["monoMuted"]))
    table = Table([[cells]], colWidths=[CONTENT_W])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), PANEL),
        ("LINEBEFORE", (0, 0), (0, 0), 3.2, colors.HexColor(bar)),
        ("LEFTPADDING", (0, 0), (-1, -1), 14),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (0, 0), 10),
        ("BOTTOMPADDING", (0, 0), (0, 0), 10),
    ]))
    return table


def _section_header(section, st):
    left = Paragraph(
        f'<font name="{FONT_MONO_BOLD}" color="#b45309">'
        f'{_esc(section["number"])}</font>&#160;&#160;'
        f'{_esc(section["title"])}',
        st["sectionTitle"],
    )
    right = Paragraph(
        _chip(section["badge"], section["badgeTone"]),
        st["sectionBadgeRight"],
    )
    table = Table(
        [[left, right]],
        colWidths=[CONTENT_W * 0.52, CONTENT_W * 0.48],
    )
    table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 16),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LINEBELOW", (0, 0), (-1, -1), 0.8, LINE),
    ]))
    table.keepWithNext = 1
    return table


def _item_card(content, bar_hex):
    table = Table([[content]], colWidths=[CONTENT_W])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), PANEL),
        ("LINEBEFORE", (0, 0), (0, 0), 3.0, colors.HexColor(bar_hex)),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    return table


def _timeline_flowables(section, st):
    if not section["events"]:
        return [Paragraph(_esc(section["empty"]), st["empty"])]
    flowables = []
    body_w = CONTENT_W - 80
    for event in section["events"]:
        tone = event["tone"]
        fg, _bg, bar = _TONE_HEX[tone]
        time_p = Paragraph(_esc(event["time"]), st["timeCol"])
        body = (
            f'<font name="{FONT_MONO_BOLD}" color="{fg}" size="8.2">'
            f'{_esc(event["kindLabel"])}</font>&#160;&#160;'
            f'<b>{_esc(event["title"])}</b>'
        )
        if event["detail"]:
            body += (
                f'<br/><font color="#64748b" size="9.1">'
                f'{_esc(event["detail"])}</font>'
            )
        body_p = Paragraph(body, st["itemBody"])
        table = Table([[time_p, body_p]], colWidths=[80, body_w])
        table.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BACKGROUND", (0, 0), (-1, -1), PANEL),
            ("LINEBEFORE", (0, 0), (0, 0), 3.0, colors.HexColor(bar)),
            ("LEFTPADDING", (0, 0), (0, 0), 10),
            ("RIGHTPADDING", (0, 0), (0, 0), 4),
            ("LEFTPADDING", (1, 0), (1, 0), 8),
            ("RIGHTPADDING", (1, 0), (1, 0), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        flowables.append(table)
        flowables.append(Spacer(1, 3))
    if flowables:
        flowables.pop()
    return flowables


def _findings_flowables(section, st):
    if not section["findings"]:
        return [Paragraph(_esc(section["empty"]), st["empty"])]
    flowables = []
    for finding in section["findings"]:
        fg, _bg, bar = _TONE_HEX[finding["tone"]]
        parts = [
            "{}&#160;&#160;<b>{}</b>".format(
                _chip(finding["badge"], finding["tone"]),
                _esc(finding["title"]),
            )
        ]
        for line in finding["lines"]:
            parts.append(
                f'<font color="#334155">{_esc(line)}</font>'
            )
        if finding["ids"]:
            parts.append(
                f'<font name="{FONT_MONO}" size="8.0" color="#64748b">'
                f'{_esc(" · ".join(finding["ids"]))}</font>'
            )
        paragraph = Paragraph("<br/>".join(parts), st["itemBody"])
        flowables.append(_item_card([paragraph], bar))
        flowables.append(Spacer(1, 4))
    if flowables:
        flowables.pop()
    return flowables


def _kv_table(rows, st, width):
    data = [
        [
            Paragraph(_esc(label.upper()), st["kvLabel"]),
            Paragraph(_esc(value), st["kvValue"]),
        ]
        for label, value in rows
    ]
    table = Table(data, colWidths=[116, max(80, width - 116)])
    table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LINEBELOW", (0, 0), (-1, -2), 0.45, HAIRLINE),
    ]))
    return table


def _agent_flowables(section, st):
    flowables = []
    responsible = section["responsible"]
    inner_w = CONTENT_W - 28
    if responsible:
        header = Paragraph(
            f'{_esc(responsible["label"])} · '
            f'<font name="{FONT_MONO_BOLD}">'
            f'{_esc(responsible["agentShort"])}</font>',
            st["agentName"],
        )
        badges = Paragraph(
            "&#160;".join([
                _chip("RESPONSABLE", "bad"),
                _chip(f"hop {responsible['hop']}", "info"),
                _chip(f"base · {responsible['basis']}", "warn"),
            ]),
            st["agentBadges"],
        )
        kv = _kv_table(
            [
                ("Agent ID", responsible["agentId"]),
                (
                    "Rôle",
                    f"{responsible['label']} · hop {responsible['hop']}",
                ),
                ("Motif", responsible["reason"]),
                ("Identifié depuis", responsible["since"]),
            ],
            st,
            inner_w,
        )
        panel = Table(
            [[header], [badges], [kv]],
            colWidths=[inner_w],
        )
        panel.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), PANEL),
            ("LINEBEFORE", (0, 0), (0, 0), 3.2, colors.HexColor("#c0392b")),
            ("LEFTPADDING", (0, 0), (-1, -1), 14),
            ("RIGHTPADDING", (0, 0), (-1, -1), 14),
            ("TOPPADDING", (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ("TOPPADDING", (0, 0), (-1, 0), 10),
            ("BOTTOMPADDING", (0, 0), (-1, 0), 2),
            ("TOPPADDING", (0, 1), (-1, 1), 0),
            ("BOTTOMPADDING", (0, 1), (-1, 1), 3),
            ("TOPPADDING", (0, 2), (-1, 2), 0),
            ("BOTTOMPADDING", (0, -1), (-1, -1), 10),
        ]))
        flowables.append(panel)
    else:
        flowables.append(Paragraph(_esc(section["empty"]), st["empty"]))

    flowables.append(Paragraph("ATTRIBUTION M6", st["subhead"]))
    if section["attribution"]:
        flowables.append(_kv_table(section["attribution"], st, CONTENT_W))
    else:
        flowables.append(Paragraph(
            "Aucune attribution M6 persistée.", st["empty"]
        ))
    if section["origin"]:
        flowables.append(Paragraph("ACTION À L'ORIGINE", st["subhead"]))
        flowables.append(_kv_table(section["origin"], st, CONTENT_W))
    return flowables


def _evidence_flowables(section, st):
    chips = [
        Paragraph(
            _chip(f"{item['label']} · {item['count']}", item["tone"]),
            st["chipsWrap"],
        )
        for item in section["counts"]
    ]
    while len(chips) % 4:
        chips.append("")
    chip_table = Table(
        [chips[index:index + 4] for index in range(0, len(chips), 4)],
        colWidths=[CONTENT_W / 4] * 4,
    )
    chip_table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    flowables = [chip_table, Spacer(1, 5)]
    for block in section["blocks"]:
        flowables.append(Paragraph(
            f'{_esc(block["title"].upper())}&#160;&#160;'
            f'<font color="#64748b">{block["count"]}</font>',
            st["subhead"],
        ))
        if not block["items"]:
            flowables.append(Paragraph(_esc(block["empty"]), st["empty"]))
            continue
        for item in block["items"]:
            badge = item["badge"]
            bar_hex = (
                _TONE_HEX[badge["tone"]][2] if badge else "#c6d0db"
            )
            title_parts = []
            if badge:
                title_parts.append(_chip(badge["text"], badge["tone"]))
            if item["title"]:
                if item["titleMono"]:
                    title_parts.append(
                        f'<font name="{FONT_MONO_BOLD}">'
                        f'{_esc(item["title"])}</font>'
                    )
                else:
                    title_parts.append(f'<b>{_esc(item["title"])}</b>')
            body = "&#160;&#160;".join(title_parts)
            for meta in item["meta"]:
                body += (
                    f'<br/><font name="{FONT_MONO}" color="#64748b" '
                    f'size="8.1">' + _esc(meta) + "</font>"
                )
            if item["note"]:
                body += (
                    f'<br/><font color="#334155" size="9.2">'
                    + _esc(item["note"]) + "</font>"
                )
            flowables.append(_item_card([Paragraph(body, st["itemBody"])], bar_hex))
            flowables.append(Spacer(1, 3))
        if flowables and isinstance(flowables[-1], Spacer):
            flowables.pop()
    return flowables


def _draw_footer(canvas, doc, mission_id):
    canvas.saveState()
    canvas.setStrokeColor(LINE)
    canvas.setLineWidth(0.6)
    canvas.line(MARGIN_X, 31, PAGE_W - MARGIN_X, 31)
    canvas.setFont(FONT_MONO, 8.0)
    canvas.setFillColor(MUTED)
    canvas.drawString(
        MARGIN_X, 20, f"AgentTrace · Journal d'audit · {mission_id}"
    )
    canvas.restoreState()


def _draw_later_header(canvas, doc, data):
    canvas.saveState()
    canvas.setFont(FONT_MONO, 8.0)
    canvas.setFillColor(MUTED)
    canvas.drawString(
        MARGIN_X,
        PAGE_H - 25,
        "AGENTTRACE · JOURNAL D'AUDIT · Mission {} · {} · Profil {}".format(
            data["missionId"], data["scenario"], data["mode"]
        ),
    )
    canvas.setStrokeColor(LINE)
    canvas.setLineWidth(0.6)
    canvas.line(MARGIN_X, PAGE_H - 30, PAGE_W - MARGIN_X, PAGE_H - 30)
    canvas.restoreState()


class _NumberedCanvas(pdf_canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        page_count = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_page_number(page_count)
            super().showPage()
        super().save()

    def _draw_page_number(self, page_count):
        self.saveState()
        self.setFont(FONT_MONO, 8.0)
        self.setFillColor(MUTED)
        self.drawRightString(
            PAGE_W - MARGIN_X,
            20,
            f"Page {self._pageNumber} / {page_count}",
        )
        self.restoreState()


def build_audit_report_pdf(panorama_data, forensic=None, approvals=None):
    """Render the A-to-Z audit report as PDF bytes."""
    data = build_audit_report_data(panorama_data, forensic, approvals)
    if not data:
        return b""

    st = _styles()
    story = [_banner(data, st), Spacer(1, 8), _decision_band(data, st)]
    for section in data["sections"]:
        story.append(_section_header(section, st))
        kind = section["kind"]
        if kind == "timeline":
            story.extend(_timeline_flowables(section, st))
        elif kind == "findings":
            story.extend(_findings_flowables(section, st))
        elif kind == "agent":
            story.extend(_agent_flowables(section, st))
        elif kind == "evidence":
            story.extend(_evidence_flowables(section, st))

    buffer = io.BytesIO()
    mission_id = data["missionId"]
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=MARGIN_X,
        rightMargin=MARGIN_X,
        topMargin=MARGIN_TOP,
        bottomMargin=MARGIN_BOTTOM,
        title=f"AgentTrace – Journal d'audit – {mission_id}",
        author="AgentTrace",
        subject=f"Rapport d'audit A→Z – {mission_id}",
        creator="AgentTrace SOC",
    )
    def _draw_first(canvas, doc_):
        _draw_footer(canvas, doc_, mission_id)

    def _draw_later(canvas, doc_):
        _draw_later_header(canvas, doc_, data)
        _draw_footer(canvas, doc_, mission_id)

    doc.build(
        story,
        onFirstPage=_draw_first,
        onLaterPages=_draw_later,
        canvasmaker=_NumberedCanvas,
    )
    return buffer.getvalue()
