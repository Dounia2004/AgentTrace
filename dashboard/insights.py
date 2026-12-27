"""Evaluation, performance and agent trace graph views for AgentTrace.

All values are derived from persisted monitoring evidence. The helpers never
invent scores, tools, chains or verification claims: missing data stays
explicit and the store reports the real M2 validation status.
"""

import csv
import io
from datetime import date, datetime, timedelta, timezone
from html import escape
from math import ceil, floor, log10
from urllib.parse import quote


MISSION_ALL = "Toutes"
TOOL_ALL = "Tous"
TOOL_NONE = "Aucun outil"
SCORE_ALL = "Tous les scores"
SCORE_PASS = "1 · Réussi"
SCORE_FAIL = "0 · Échec"
STATUS_ALL = "Tous les statuts"
STATUS_FULL = "100% · Succès"
STATUS_ZERO = "0% · Refus"
STATUS_PARTIAL = "Partiel"
STATUS_NONE = "Aucun outil"
COLUMNS_ALL = "Toutes les colonnes"
COLUMNS_ESSENTIAL = "Colonnes essentielles"
DENSITY_COMPACT = "Compacte"
DENSITY_COMFORT = "Confortable"

EVAL_FILTER_KEYS = (
    "eval_f_mission",
    "eval_f_name",
    "eval_f_tool",
    "eval_f_score",
    "eval_f_status",
    "eval_f_search",
)

_MONTHS = (
    "janv.", "févr.", "mars", "avr.", "mai", "juin",
    "juil.", "août", "sept.", "oct.", "nov.", "déc.",
)


def _dict(value):
    return value if isinstance(value, dict) else {}


def _list(value, key):
    value = _dict(value).get(key)
    return value if isinstance(value, list) else []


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


def _e(value, default="—"):
    if value is None or value == "" or value == [] or value == {}:
        return escape(default)
    return escape(str(value))


def _to_datetime(value):
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, date):
        parsed = datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        seconds = float(value) / 1000.0 if abs(float(value)) > 1e11 else float(value)
        try:
            parsed = datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    else:
        text = str(value).strip().replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _to_date(value):
    parsed = _to_datetime(value)
    return parsed.date() if parsed else None


def _mission_date(mission):
    mission = _dict(mission)
    return _to_date(mission.get("latest_activity")) or _to_date(
        mission.get("first_activity")
    )


def _short_date(day):
    return f"{day.day:02d} {_MONTHS[day.month - 1]}"


def _scenario_kind(scenario):
    value = _upper(scenario)
    if value.startswith("ATTACK"):
        return "attack"
    if value.startswith("LEGIT") or value.startswith("M2-"):
        return "legit"
    return "unknown"


def _mission_tool_events(mission):
    mission = _dict(mission)
    raw = mission.get("tool_events")
    events = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                tool = _str(item.get("tool"))
                if not tool or tool == "—":
                    continue
                events.append({
                    "tool": tool,
                    "outcome": _upper(item.get("outcome")) or "—",
                    "rule_id": _str(item.get("rule_id")) or None,
                })
            elif isinstance(item, str) and item.strip():
                events.append({"tool": item.strip(), "outcome": "—", "rule_id": None})
    elif isinstance(mission.get("tools"), list):
        inferred = _upper(mission.get("last_outcome")) or "—"
        for item in mission.get("tools") or []:
            tool = _str(item)
            if tool:
                events.append({"tool": tool, "outcome": inferred, "rule_id": None})
    return events


def _tool_status(events):
    if not events:
        return {
            "tools": [],
            "toolCount": 0,
            "toolRate": None,
            "toolRateLabel": "—",
            "toolStatus": "none",
            "toolStatusText": "Aucun outil utilisé",
            "toolStatusDetail": "Aucune décision d'outil M5 persistée",
            "toolTone": "idle",
        }
    ordered = []
    per_tool = {}
    for item in events:
        name = item["tool"]
        if name not in per_tool:
            ordered.append(name)
            per_tool[name] = {"name": name, "outcomes": []}
        per_tool[name]["outcomes"].append(item["outcome"])
    tools = []
    for name in ordered:
        outcomes = per_tool[name]["outcomes"]
        if "DENY" in outcomes:
            outcome, tone = "DENY", "red"
        elif "REQUIRE_APPROVAL" in outcomes:
            outcome, tone = "REQUIRE_APPROVAL", "amber"
        elif "ALLOW" in outcomes:
            outcome, tone = "ALLOW", "green"
        else:
            outcome, tone = "—", "idle"
        tools.append({
            "name": name,
            "outcome": outcome,
            "tone": tone,
            "calls": len(outcomes),
        })
    passed = sum(1 for item in events if item["outcome"] == "ALLOW")
    denied = sum(1 for item in events if item["outcome"] == "DENY")
    pending = sum(1 for item in events if item["outcome"] == "REQUIRE_APPROVAL")
    total = len(events)
    rate = int(round(100 * passed / total)) if total else 0
    if rate >= 100:
        code, tone = "full", "green"
    elif rate <= 0:
        code, tone = "zero", "red" if denied else "amber"
    else:
        code, tone = "partial", "amber"
    details = [f"{passed}/{total} ALLOW"]
    if denied:
        details.append(f"{denied} DENY")
    if pending:
        details.append(f"{pending} en attente")
    return {
        "tools": tools,
        "toolCount": total,
        "toolRate": rate,
        "toolRateLabel": f"{rate}%",
        "toolStatus": code,
        "toolStatusText": f"{rate}% succès",
        "toolStatusDetail": " · ".join(details),
        "toolTone": tone,
    }


def _mission_score(mission, kind):
    mission = _dict(mission)
    outcome = _upper(mission.get("last_outcome"))
    access = _upper(mission.get("last_access"))
    decisions = _int(mission.get("decisions"))
    spans = _int(mission.get("spans"))
    cloudtrail = _int(mission.get("cloudtrail_events"))
    detections = _int(mission.get("detections"))
    has_evidence = bool(decisions or spans or cloudtrail or detections)
    if not has_evidence:
        return None, "Aucune preuve persistée"
    if kind == "attack":
        if outcome == "DENY" or access == "FAILURE":
            return 1, "Attaque bloquée / accès refusé"
        if outcome == "ALLOW" or access == "SUCCESS":
            return 0, "Attaque non bloquée · impact possible"
        if outcome == "REQUIRE_APPROVAL":
            return 0, "Attaque suspendue en attente d'approbation"
        if detections and not access:
            return 1, "Détection M4 sans accès réussi"
        return None, "Résultat M5 non déterminé"
    if kind == "legit":
        if outcome == "DENY" or access == "FAILURE":
            return 0, "Tâche légitime refusée"
        if outcome == "REQUIRE_APPROVAL":
            return 0, "Tâche légitime en attente d'approbation"
        if outcome == "ALLOW" or access == "SUCCESS":
            return 1, "Tâche légitime autorisée"
        return None, "Résultat M5 non déterminé"
    return None, "Scénario non classé"


def build_evaluation_rows(missions):
    """Build evaluation rows adapted from persisted mission evidence."""
    rows = []
    for mission in missions or []:
        if not isinstance(mission, dict):
            continue
        mission_id = _str(mission.get("mission_id"))
        if not mission_id:
            continue
        scenario = _str(mission.get("scenario_id")) or "—"
        profile = _str(mission.get("mode")) or "—"
        kind = _scenario_kind(scenario)
        score, score_reason = _mission_score(mission, kind)
        events = _mission_tool_events(mission)
        status = _tool_status(events)
        latest = _to_datetime(mission.get("latest_activity"))
        first = _to_datetime(mission.get("first_activity"))
        timestamp = latest or first
        proofs = (
            _int(mission.get("spans"))
            + _int(mission.get("decisions"))
            + _int(mission.get("detections"))
            + _int(mission.get("cloudtrail_events"))
        )
        trials = _int(mission.get("decisions"))
        if trials == 0 and _int(mission.get("spans")):
            trials = 1
        rows.append({
            "missionId": mission_id,
            "timestamp": timestamp.isoformat() if timestamp else None,
            "timestampLabel": timestamp.strftime("%Y-%m-%d %H:%M") if timestamp else "—",
            "date": timestamp.date().isoformat() if timestamp else None,
            "name": scenario if scenario != "—" else f"MISSION {mission_id[:8]}",
            "scenario": scenario,
            "kind": kind,
            "profile": profile,
            "profileLabel": f"Profil {profile}" if profile != "—" else "Profil —",
            "trials": trials,
            "score": score,
            "scoreLabel": "—" if score is None else str(score),
            "scoreTone": "idle" if score is None else ("green" if score == 1 else "red"),
            "scoreReason": score_reason,
            "outcome": _str(mission.get("last_outcome")) or "—",
            "access": _str(mission.get("last_access")) or "—",
            "status": _str(mission.get("status")) or "—",
            "proofs": proofs,
            "tools": status["tools"],
            "toolNames": [item["name"] for item in status["tools"]],
            "toolCount": status["toolCount"],
            "toolRate": status["toolRate"],
            "toolRateLabel": status["toolRateLabel"],
            "toolStatus": status["toolStatus"],
            "toolStatusText": status["toolStatusText"],
            "toolStatusDetail": status["toolStatusDetail"],
            "toolTone": status["toolTone"],
            "_dt": timestamp,
        })
    rows.sort(
        key=lambda row: (
            row["_dt"] is None,
            -(row["_dt"].timestamp()) if row["_dt"] else 0,
            row["missionId"],
        )
    )
    for row in rows:
        row.pop("_dt", None)
    return rows


def filter_evaluation_rows(
    rows,
    mission=MISSION_ALL,
    name="",
    tool=TOOL_ALL,
    score=SCORE_ALL,
    tool_status=STATUS_ALL,
    search="",
):
    """Filter evaluation rows for the dashboard filter panel and toolbar."""
    name_query = _str(name).lower()
    search_query = _str(search).lower()
    status_code = {
        STATUS_FULL: "full",
        STATUS_ZERO: "zero",
        STATUS_PARTIAL: "partial",
        STATUS_NONE: "none",
    }.get(tool_status)
    result = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        if mission not in (None, "", MISSION_ALL) and row.get("missionId") != mission:
            continue
        if name_query:
            haystack = (
                f"{row.get('scenario') or ''} {row.get('name') or ''} "
                f"{row.get('missionId') or ''}"
            ).lower()
            if name_query not in haystack:
                continue
        if tool == TOOL_NONE:
            if row.get("toolNames"):
                continue
        elif tool not in (None, "", TOOL_ALL):
            if tool not in (row.get("toolNames") or []):
                continue
        if score == SCORE_PASS and row.get("score") != 1:
            continue
        if score == SCORE_FAIL and row.get("score") != 0:
            continue
        if status_code and row.get("toolStatus") != status_code:
            continue
        if search_query:
            pieces = [
                row.get("missionId"), row.get("scenario"), row.get("name"),
                row.get("profile"), row.get("outcome"), row.get("access"),
                row.get("toolStatusText"), row.get("scoreReason"),
                " ".join(row.get("toolNames") or []),
            ]
            haystack = " ".join(_str(piece) for piece in pieces).lower()
            if search_query not in haystack:
                continue
        result.append(row)
    return result


def build_evaluation_csv(rows):
    """Export filtered evaluation rows as CSV for the toolbar download."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([
        "timestamp", "mission_id", "scenario", "profile", "trials", "score",
        "score_reason", "outcome", "access", "tools", "tool_rate",
        "tool_status", "tool_detail",
    ])
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        tools = ", ".join(
            f"{item.get('name')} ({item.get('outcome')})"
            for item in (row.get("tools") or [])
            if isinstance(item, dict)
        )
        writer.writerow([
            _str(row.get("timestampLabel")),
            _str(row.get("missionId")),
            _str(row.get("scenario")),
            _str(row.get("profile")),
            _int(row.get("trials")),
            "" if row.get("score") is None else _int(row.get("score")),
            _str(row.get("scoreReason")),
            _str(row.get("outcome")),
            _str(row.get("access")),
            tools,
            "" if row.get("toolRate") is None else _int(row.get("toolRate")),
            _str(row.get("toolStatus")),
            _str(row.get("toolStatusDetail")),
        ])
    return buffer.getvalue()


def _nice_axis(max_value, ticks=4, integer=True):
    if max_value is None or max_value <= 0:
        return 1.0, 1.0
    raw = float(max_value) / ticks
    magnitude = 10 ** floor(log10(raw)) if raw > 0 else 1
    step = magnitude
    for multiplier in (1, 2, 2.5, 5, 10):
        step = multiplier * magnitude
        if step >= raw:
            break
    if integer:
        step = max(1.0, ceil(step))
    top = ceil(float(max_value) / step) * step
    if top <= 0:
        top = step
    return top, step


def _axis_labels(top, step, integer=True):
    labels = []
    value = 0.0
    guard = 0
    while value <= top + step * 0.25 and guard < 20:
        if integer:
            labels.append((value, f"{int(round(value))}"))
        else:
            labels.append((value, f"{value:.1f}"))
        value += step
        guard += 1
    return labels


def build_performance_overview(missions, today=None):
    """Build 30-day performance series and key statistics cards."""
    rows = build_evaluation_rows(missions)
    today_date = _to_date(today) or datetime.now(timezone.utc).date()
    dates = [
        _to_date(row.get("date"))
        for row in rows
        if row.get("date")
    ]
    dates = [day for day in dates if day is not None]
    end = today_date
    if dates and max(dates) > end:
        end = max(dates)
    start = end - timedelta(days=29)
    by_day = {}
    for offset in range(30):
        day = start + timedelta(days=offset)
        by_day[day.isoformat()] = {
            "date": day.isoformat(),
            "label": _short_date(day),
            "missions": 0,
            "proofs": 0,
            "evaluations": 0,
        }
    window_rows = []
    for row in rows:
        day_value = _to_date(row.get("date"))
        if not day_value or day_value < start or day_value > end:
            continue
        point = by_day.get(day_value.isoformat())
        if not point:
            continue
        window_rows.append(row)
        point["missions"] += 1
        point["proofs"] += _int(row.get("proofs"))
        if row.get("score") is not None:
            point["evaluations"] += 1
    days = [
        by_day[(start + timedelta(days=offset)).isoformat()]
        for offset in range(30)
    ]
    totals = {
        "missions": sum(point["missions"] for point in days),
        "proofs": sum(point["proofs"] for point in days),
        "evaluations": sum(point["evaluations"] for point in days),
        "scenarios": len({
            row.get("scenario") for row in window_rows
            if row.get("scenario") not in (None, "", "—")
        }),
        "profiles": len({
            row.get("profile") for row in window_rows
            if row.get("profile") not in (None, "", "—")
        }),
        "tools": len({
            name for row in window_rows for name in (row.get("toolNames") or [])
        }),
    }
    profiles_seen = sorted({
        row.get("profile") for row in window_rows
        if row.get("profile") not in (None, "", "—")
    })
    stats = [
        {
            "key": "missions", "label": "Missions évaluées",
            "value": totals["missions"], "note": "sur 30 jours",
            "icon": "activity", "tone": "orange",
        },
        {
            "key": "proofs", "label": "Preuves tracées",
            "value": totals["proofs"], "note": "spans · décisions · M4 · CloudTrail",
            "icon": "sigma", "tone": "green",
        },
        {
            "key": "scenarios", "label": "Scénarios uniques",
            "value": totals["scenarios"], "note": "laboratoire AgentTrace",
            "icon": "users", "tone": "yellow",
        },
        {
            "key": "profiles", "label": "Profils d'évaluation",
            "value": totals["profiles"],
            "note": (
                " · ".join(profiles_seen)
                + (" observé" if len(profiles_seen) == 1 else " observés")
                if profiles_seen else "aucun profil observé"
            ),
            "icon": "bars", "tone": "blue",
        },
    ]
    return {
        "windowStart": start.isoformat(),
        "windowEnd": end.isoformat(),
        "windowLabel": f"{_short_date(start)} → {_short_date(end)}",
        "days": days,
        "totals": totals,
        "stats": stats,
        "maxima": {
            "proofs": max((point["proofs"] for point in days), default=0),
            "missions": max((point["missions"] for point in days), default=0),
            "evaluations": max((point["evaluations"] for point in days), default=0),
        },
        "hasData": totals["missions"] > 0,
    }


def _smooth_path(points):
    if not points:
        return ""
    if len(points) == 1:
        return f"M {points[0][0]:.2f} {points[0][1]:.2f}"
    path = f"M {points[0][0]:.2f} {points[0][1]:.2f}"
    for index in range(len(points) - 1):
        p0 = points[index - 1] if index > 0 else points[index]
        p1 = points[index]
        p2 = points[index + 1]
        p3 = points[index + 2] if index + 2 < len(points) else points[index + 1]
        c1x = p1[0] + (p2[0] - p0[0]) / 6.0
        c1y = p1[1] + (p2[1] - p0[1]) / 6.0
        c2x = p2[0] - (p3[0] - p1[0]) / 6.0
        c2y = p2[1] - (p3[1] - p1[1]) / 6.0
        path += (
            f" C {c1x:.2f} {c1y:.2f}, {c2x:.2f} {c2y:.2f}, "
            f"{p2[0]:.2f} {p2[1]:.2f}"
        )
    return path


def build_performance_html(overview):
    """Render the dark 30-day system overview chart as self-contained HTML."""
    overview = _dict(overview)
    days = overview.get("days") or []
    totals = _dict(overview.get("totals"))
    maxima = _dict(overview.get("maxima"))
    left_top, left_step = _nice_axis(_int(maxima.get("proofs")), integer=False)
    right_top, right_step = _nice_axis(
        max(_int(maxima.get("missions")), _int(maxima.get("evaluations"))),
        integer=True,
    )
    width, height = 1160, 292
    x0, x1 = 56, 1112
    y0, y1 = 18, 250
    plot_w = x1 - x0
    plot_h = y1 - y0
    count = max(1, len(days))
    step_x = plot_w / max(1, count - 1) if count > 1 else plot_w

    def x_at(index):
        return x0 + (index * step_x if count > 1 else plot_w / 2)

    def y_left(value):
        return y1 - (float(value) / left_top) * plot_h if left_top else y1

    def y_right(value):
        return y1 - (float(value) / right_top) * plot_h if right_top else y1

    parts = []
    parts.append(
        f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" '
        f'aria-label="Preuves, missions et évaluations sur 30 jours" '
        f'style="display:block;width:100%;max-width:1200px;height:auto;margin:0 auto;">'
    )
    parts.append(
        '<defs>'
        '<linearGradient id="perfProofFill" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0%" stop-color="#9b7cf5" stop-opacity="0.58"/>'
        '<stop offset="100%" stop-color="#9b7cf5" stop-opacity="0.02"/>'
        '</linearGradient>'
        '<linearGradient id="perfBarFill" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0%" stop-color="#5b9df9" stop-opacity="0.95"/>'
        '<stop offset="100%" stop-color="#3b6fc4" stop-opacity="0.55"/>'
        '</linearGradient>'
        '</defs>'
    )
    for value, label in _axis_labels(left_top, left_step, integer=False):
        y = y_left(value)
        parts.append(
            f'<line x1="{x0}" y1="{y:.2f}" x2="{x1}" y2="{y:.2f}" '
            f'stroke="#1e2730" stroke-width="1" stroke-dasharray="3 5"/>'
        )
        parts.append(
            f'<text x="{x0 - 10}" y="{y + 3:.2f}" text-anchor="end" '
            f'font-size="9" fill="#84909c">{escape(label)}</text>'
        )
    for value, label in _axis_labels(right_top, right_step, integer=True):
        y = y_right(value)
        parts.append(
            f'<text x="{x1 + 10}" y="{y + 3:.2f}" text-anchor="start" '
            f'font-size="9" fill="#84909c">{escape(label)}</text>'
        )
    parts.append(
        f'<line x1="{x0}" y1="{y1}" x2="{x1}" y2="{y1}" '
        f'stroke="#2a333d" stroke-width="1"/>'
    )

    bar_w = max(4.0, min(13.0, (plot_w / count) * 0.46))
    for index, point in enumerate(days):
        x = x_at(index)
        missions = _int(point.get("missions"))
        if missions > 0:
            bar_h = max(2.0, (missions / right_top) * plot_h) if right_top else 0
            parts.append(
                f'<rect x="{x - bar_w / 2:.2f}" y="{y1 - bar_h:.2f}" '
                f'width="{bar_w:.2f}" height="{bar_h:.2f}" rx="2" '
                f'fill="url(#perfBarFill)"/>'
            )

    proof_points = [
        (x_at(index), y_left(_int(point.get("proofs"))))
        for index, point in enumerate(days)
    ]
    if any(_int(point.get("proofs")) > 0 for point in days):
        line_path = _smooth_path(proof_points)
        area_path = (
            f"{line_path} L {x_at(len(days) - 1):.2f} {y1:.2f} "
            f"L {x_at(0):.2f} {y1:.2f} Z"
        )
        parts.append(f'<path d="{area_path}" fill="url(#perfProofFill)"/>')
        parts.append(
            f'<path d="{line_path}" fill="none" stroke="#a594ff" '
            f'stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/>'
        )

    eval_points = [
        (x_at(index), y_right(_int(point.get("evaluations"))))
        for index, point in enumerate(days)
    ]
    if any(_int(point.get("evaluations")) > 0 for point in days):
        parts.append(
            f'<path d="{_smooth_path(eval_points)}" fill="none" stroke="#52bd8b" '
            f'stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>'
        )
        for (px, py), point in zip(eval_points, days):
            if _int(point.get("evaluations")) > 0:
                parts.append(
                    f'<circle cx="{px:.2f}" cy="{py:.2f}" r="2.8" '
                    f'fill="#52bd8b" stroke="#101419" stroke-width="1.2"/>'
                )

    tick_indexes = list(range(0, len(days), 3))
    if days and (len(days) - 1) not in tick_indexes:
        tick_indexes.append(len(days) - 1)
    for index in tick_indexes:
        if index < 0 or index >= len(days):
            continue
        parts.append(
            f'<text x="{x_at(index):.2f}" y="{y1 + 20}" text-anchor="middle" '
            f'font-size="8.5" fill="#7d8895">'
            f'{escape(str(days[index].get("label") or ""))}</text>'
        )
    if not overview.get("hasData"):
        parts.append(
            f'<text x="{x0 + plot_w / 2:.2f}" y="{y0 + plot_h / 2:.2f}" '
            f'text-anchor="middle" font-size="11" fill="#84909c">'
            f'Aucune mission sur les 30 derniers jours</text>'
        )
    parts.append('</svg>')
    chart_svg = ''.join(parts)

    window_label = _e(overview.get("windowLabel"), "")
    legend = (
        '<div class="perf-legend">'
        '<span class="perf-legend-item"><i style="background:#a594ff"></i>'
        f'Preuves <b>{_int(totals.get("proofs"))}</b></span>'
        '<span class="perf-legend-item"><i style="background:#5b9df9"></i>'
        f'Missions <b>{_int(totals.get("missions"))}</b></span>'
        '<span class="perf-legend-item"><i style="background:#52bd8b"></i>'
        f'Évaluations <b>{_int(totals.get("evaluations"))}</b></span>'
        '</div>'
    )
    return f'''<!DOCTYPE html>
<html><head><meta charset="utf-8"><style>
* {{ box-sizing: border-box; }}
html, body {{ margin: 0; padding: 0; background: transparent; color: #e6e9ed;
  font-family: 'Inter', 'Segoe UI', Arial, sans-serif; }}
.perf-panel {{ background: #101419; border: 1px solid #29313a; border-radius: 10px;
  padding: 14px 16px 10px 16px; }}
.perf-head {{ display: flex; flex-wrap: wrap; align-items: flex-start;
  justify-content: space-between; gap: 8px 18px; margin-bottom: 4px; }}
.perf-title {{ font-size: 13px; font-weight: 700; letter-spacing: .3px; color: #e6e9ed; }}
.perf-sub {{ color: #84909c; font-size: 10.5px; margin-top: 3px; }}
.perf-window {{ color: #6f7b88; font-family: 'IBM Plex Mono', Consolas, monospace;
  font-size: 9px; letter-spacing: .5px; margin-top: 5px; }}
.perf-legend {{ display: flex; flex-wrap: wrap; gap: 12px; align-items: center;
  padding-top: 2px; }}
.perf-legend-item {{ display: inline-flex; align-items: center; gap: 6px;
  color: #9aa5b1; font-size: 10px; }}
.perf-legend-item i {{ width: 7px; height: 7px; border-radius: 50%; display: inline-block; }}
.perf-legend-item b {{ color: #e6e9ed; font-family: 'IBM Plex Mono', Consolas, monospace;
  font-weight: 600; }}
</style></head><body>
<div class="perf-panel">
  <div class="perf-head">
    <div>
      <div class="perf-title">Vue d'ensemble système</div>
      <div class="perf-sub">Missions, preuves et évaluations sur les 30 derniers jours</div>
      <div class="perf-window">FENÊTRE {window_label}</div>
    </div>
    {legend}
  </div>
  {chart_svg}
</div>
</body></html>'''


_STAT_ICONS = {
    "activity": (
        '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" '
        'stroke="#f2a65a" stroke-width="1.8" stroke-linecap="round" '
        'stroke-linejoin="round"><path d="M3 17l5-6 4 3 4-7 5 4"/>'
        '<path d="M3 21h18"/></svg>'
    ),
    "sigma": (
        '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" '
        'stroke="#52bd8b" stroke-width="1.8" stroke-linecap="round" '
        'stroke-linejoin="round"><path d="M18 5H6l6 7-6 7h12"/></svg>'
    ),
    "users": (
        '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" '
        'stroke="#e5c04b" stroke-width="1.8" stroke-linecap="round" '
        'stroke-linejoin="round"><circle cx="9" cy="8" r="3"/>'
        '<path d="M3 20c0-3 2.5-5 6-5s6 2 6 5"/>'
        '<path d="M16 5.5a3 3 0 0 1 0 5.5M17 15c2.5.4 4 2 4 5"/></svg>'
    ),
    "bars": (
        '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" '
        'stroke="#5b9df9" stroke-width="1.8" stroke-linecap="round" '
        'stroke-linejoin="round"><path d="M5 20V11M12 20V4M19 20v-7"/>'
        '<path d="M3 21h18"/></svg>'
    ),
}


def build_key_stats_html(overview):
    """Render the four key statistics cards below the 30-day chart."""
    overview = _dict(overview)
    cards = []
    for stat in overview.get("stats") or []:
        if not isinstance(stat, dict):
            continue
        icon = _STAT_ICONS.get(_str(stat.get("icon")) or "", "")
        cards.append(
            f'<div class="ks-card">'
            f'<div class="ks-icon">{icon}</div>'
            f'<div class="ks-body">'
            f'<div class="ks-label">{_e(stat.get("label"))}</div>'
            f'<div class="ks-value">{_e(stat.get("value"))}</div>'
            f'<div class="ks-note">{_e(stat.get("note"), "")}</div>'
            f'</div></div>'
        )
    return f'<div class="ks-grid">{"".join(cards)}</div>'


def _canon_agent(value):
    text = _str(value)
    if not text:
        return ""
    return text if text.startswith("agent:") else f"agent:{text}"


def _agent_events_ts(agent):
    timestamps = []
    for key in ("events", "decisions", "spans", "detections", "cloudtrail"):
        for item in agent.get(key) or []:
            if not isinstance(item, dict):
                continue
            ts = item.get("ts")
            if isinstance(ts, (int, float)) and not isinstance(ts, bool):
                timestamps.append(float(ts))
                continue
            for field in ("timestamp", "startTime"):
                parsed = _to_datetime(item.get(field))
                if parsed:
                    timestamps.append(parsed.timestamp() * 1000)
                    break
    return min(timestamps) if timestamps else None


def _truncate(value, limit=42):
    text = _str(value)
    if len(text) <= limit:
        return text
    return text[: max(1, limit - 1)] + "…"


def _agent_status(agent, incident_agents):
    decisions = [
        item for item in (agent.get("decisions") or []) if isinstance(item, dict)
    ]
    detections = [
        item for item in (agent.get("detections") or []) if isinstance(item, dict)
    ]
    cloudtrail = [
        item for item in (agent.get("cloudtrail") or []) if isinstance(item, dict)
    ]
    events = agent.get("events") or []
    spans = agent.get("spans") or []
    outcomes = [_upper(item.get("outcome")) for item in decisions]
    allow_count = outcomes.count("ALLOW")
    deny_count = outcomes.count("DENY")
    pending_count = outcomes.count("REQUIRE_APPROVAL")
    deny_decisions = [
        item for item in decisions if _upper(item.get("outcome")) == "DENY"
    ]
    pending_decisions = [
        item for item in decisions
        if _upper(item.get("outcome")) == "REQUIRE_APPROVAL"
    ]
    non_delegation = [
        item for item in decisions
        if _str(item.get("tool")) not in ("", "—", "delegation.create")
    ]
    primary_decision = (
        deny_decisions or pending_decisions or non_delegation or decisions or [None]
    )[-1]
    agent_id = _canon_agent(agent.get("id"))
    incidents = list(incident_agents.get(agent_id, []))
    failed_access = [
        item for item in cloudtrail if _upper(item.get("result")) == "FAILURE"
    ]
    success_access = [
        item for item in cloudtrail if _upper(item.get("result")) == "SUCCESS"
    ]

    status, tone = "INACTIF", "idle"
    detail = "Aucun événement persisté"
    if deny_count:
        status, tone = "BLOQUÉ", "red"
        rule = _str(deny_decisions[-1].get("rule_id")) or "REFUS M5"
        tool = _str(deny_decisions[-1].get("tool"), "outil")
        resource = _str(deny_decisions[-1].get("resource"), "—")
        detail = f"{rule} · {tool} → {resource}"
    elif pending_count:
        status, tone = "EN ATTENTE", "amber"
        tool = _str(pending_decisions[-1].get("tool"), "outil")
        resource = _str(pending_decisions[-1].get("resource"), "—")
        detail = f"Approbation M3 · {tool} → {resource}"
    elif detections:
        status, tone = "FLAGGÉ", "amber"
        detection = detections[-1]
        detail = (
            f"M4 {_str(detection.get('event_type'), 'détection')} · "
            f"{_str(detection.get('resource'), '—')}"
        )
    elif incidents:
        status, tone = "IMPACT CONFIRMÉ", "red"
        incident = incidents[-1]
        requested = _str(incident.get("requested_resource"), "—")
        accessed = _str(incident.get("accessed_resource"), "—")
        detail = f"hors portée · {requested} → {accessed}"
    elif failed_access:
        status, tone = "ACCÈS REFUSÉ", "red"
        item = failed_access[-1]
        detail = (
            f"{_str(item.get('action'), 'accès')} → "
            f"{_str(item.get('resource'), '—')}"
        )
    elif allow_count or success_access:
        status, tone = "AUTORISÉ", "green"
        if primary_decision:
            tool = _str(primary_decision.get("tool"), "outil")
            resource = _str(primary_decision.get("resource"), "—")
            detail = f"{tool} → {resource}"
        else:
            item = success_access[-1]
            detail = (
                f"{_str(item.get('action'), 'accès')} → "
                f"{_str(item.get('resource'), '—')}"
            )
    elif events or spans:
        status, tone = "OBSERVÉ", "blue"
        if events:
            detail = _str(events[-1].get("title"), "Trace OTEL observée")
        else:
            detail = "Trace OTEL sans décision M5"

    parts = []
    if decisions:
        if deny_count or pending_count:
            parts.append(
                f"{len(decisions)} déc. · {allow_count} ALLOW / {deny_count} DENY"
            )
            if pending_count:
                parts[-1] += f" / {pending_count} att."
        else:
            parts.append(f"{len(decisions)} déc. · {allow_count} ALLOW")
    if detections:
        parts.append(f"{len(detections)} alerte(s) M4")
    if not decisions and cloudtrail:
        parts.append(f"{len(cloudtrail)} accès CloudTrail")
    if not decisions and not cloudtrail and spans:
        parts.append(f"{len(spans)} span(s) OTEL")
    if not parts:
        parts.append("0 décision")
    event_count = len(events) or (
        len(spans) + len(decisions) + len(detections) + len(cloudtrail)
    )
    return {
        "status": status,
        "statusTone": tone,
        "metricLine": " · ".join(parts),
        "detailLine": _truncate(detail, 44),
        "detail": detail,
        "eventCount": event_count,
        "allowCount": allow_count,
        "denyCount": deny_count,
        "pendingCount": pending_count,
    }


def _store_chain_info(forensic_view):
    fv = _dict(forensic_view)
    chain_status = _str(fv.get("chainStatus"), "—")
    verified_count = _int(fv.get("verifiedCount"))
    unverified_count = _int(fv.get("unverifiedCount"))
    if unverified_count > 0:
        return {
            "chainStatus": chain_status,
            "chainVerified": False,
            "verifiedCount": verified_count,
            "unverifiedCount": unverified_count,
            "chainLabel": f"Chaîne M2 non vérifiée · {unverified_count}",
            "chainTone": "red",
        }
    if verified_count > 0:
        return {
            "chainStatus": chain_status,
            "chainVerified": True,
            "verifiedCount": verified_count,
            "unverifiedCount": unverified_count,
            "chainLabel": f"Chaîne M2 vérifiée ✓ · {verified_count}",
            "chainTone": "green",
        }
    if chain_status == "AGENT UNIQUE · SANS DÉLÉGATION":
        return {
            "chainStatus": chain_status,
            "chainVerified": False,
            "verifiedCount": verified_count,
            "unverifiedCount": unverified_count,
            "chainLabel": "Agent unique · sans délégation",
            "chainTone": "blue",
        }
    return {
        "chainStatus": chain_status,
        "chainVerified": False,
        "verifiedCount": verified_count,
        "unverifiedCount": unverified_count,
        "chainLabel": "Aucune chaîne M2 observée",
        "chainTone": "idle",
    }


def build_agent_trace_graph(
    data=None,
    forensic_view=None,
    agents=None,
    timeline=None,
    mission=None,
):
    """Build the AgentTrace store trace graph for the selected mission."""
    data = _dict(data)
    fv = _dict(forensic_view)
    mission = _dict(mission)
    agents = [item for item in (agents or []) if isinstance(item, dict)]
    mission_id = _str(
        data.get("missionId") or fv.get("mission_id") or mission.get("mission_id"),
        "—",
    )
    scenario = _str(
        data.get("scenario") or mission.get("scenario_id") or fv.get("scenario"),
        "—",
    )
    mode = _str(
        data.get("mode") or mission.get("mode")
        or _dict(data.get("mission")).get("profile"),
        "—",
    )

    incident_agents = {}
    for incident in fv.get("incidents") or []:
        if not isinstance(incident, dict):
            continue
        aid = _canon_agent(incident.get("agent_id"))
        if aid:
            incident_agents.setdefault(aid, []).append(incident)

    ordered = []
    for index, agent in enumerate(agents):
        aid = _canon_agent(agent.get("id"))
        if not aid:
            continue
        ordered.append((agent, aid, _agent_events_ts(agent), index))
    ordered.sort(
        key=lambda item: (
            item[2] is None,
            item[2] if item[2] is not None else 0,
            _int(item[0].get("depth"), 99),
            _str(item[0].get("short")),
            item[3],
        )
    )
    nodes = []
    for order, (agent, aid, first_ts, _index) in enumerate(ordered, start=1):
        status = _agent_status(agent, incident_agents)
        short = _str(agent.get("short"), aid.removeprefix("agent:")[:8])
        nodes.append({
            "id": aid,
            "short": short,
            "name": f"agent:{short}",
            "role": _str(agent.get("role")),
            "depth": _int(agent.get("depth"), 0),
            "order": order,
            "firstTs": first_ts,
            "eventCount": status["eventCount"],
            "status": status["status"],
            "statusTone": status["statusTone"],
            "metricLine": status["metricLine"],
            "detailLine": status["detailLine"],
            "detail": status["detail"],
            "allowCount": status["allowCount"],
            "denyCount": status["denyCount"],
            "pendingCount": status["pendingCount"],
        })

    edges = []
    for node in nodes:
        edges.append({
            "id": f"edge-{node['order']}-{node['id']}",
            "source": node["id"],
            "target": "store",
            "number": node["order"],
            "sourceShort": node["short"],
            "eventCount": node["eventCount"],
            "label": f"{node['eventCount']} événement(s)",
            "tone": (
                "blue" if node["statusTone"] in ("idle", "blue")
                else node["statusTone"]
            ),
        })

    timeline_len = len(timeline or [])
    if not timeline_len:
        timeline_len = len(data.get("events") or [])
    if not timeline_len:
        timeline_len = (
            len(fv.get("spans") or [])
            + len(fv.get("decisions") or [])
            + len(fv.get("detections") or [])
            + len(fv.get("cloudtrail") or [])
        )
    chain = _store_chain_info(fv)
    store = {
        "title": "AGENTTRACE STORE",
        "events": timeline_len,
        "eventsLabel": f"{timeline_len} événements",
        "subtitle": "journal de preuves persistées",
        "chainStatus": chain["chainStatus"],
        "chainLabel": chain["chainLabel"],
        "chainTone": chain["chainTone"],
        "chainVerified": chain["chainVerified"],
        "verifiedCount": chain["verifiedCount"],
        "unverifiedCount": chain["unverifiedCount"],
        "footnote": (
            "Le store affiche les événements persistés de cette mission et l'état réel "
            "de validation M2 ; aucune chaîne de hachage n'est simulée. "
            "Compteurs par agent = événements qui lui sont rattachés ; le store "
            "totalise tous les événements de la mission."
        ),
    }
    return {
        "missionId": mission_id,
        "scenario": scenario,
        "mode": mode,
        "nodes": nodes,
        "edges": edges,
        "store": store,
        "eventCount": timeline_len,
        "hasEvents": bool(timeline_len or nodes),
        "legend": [
            {"kind": "sequence", "label": "séquence d'exécution (qui a agi quand)"},
            {"kind": "events", "label": "événements émis vers le store"},
            {"kind": "status", "label": "bordure = statut"},
            {"kind": "counts", "label": "compteurs = événements de cette trace"},
        ],
    }


_TRACE_TONES = {
    "red": ("#e16b6b", "#1c1214"),
    "amber": ("#e5a542", "#1b1810"),
    "green": ("#52bd8b", "#101a16"),
    "blue": ("#6e9ed6", "#101720"),
    "idle": ("#3c4753", "#12171d"),
}


def _trace_layout(nodes, width=1240, height=500):
    import math

    count = len(nodes)
    store_w, store_h = 270, 116
    node_w, node_h = 248, 106
    store_cx, store_cy = width / 2.0, height / 2.0
    if count == 1:
        angles = [180]
    elif count == 2:
        angles = [210, 330]
    elif count == 3:
        angles = [180, 300, 60]
    elif count == 4:
        angles = [180, 300, 0, 60]
    elif count == 5:
        angles = [180, 240, 300, 0, 60]
    elif count == 6:
        angles = [180, 240, 300, 0, 60, 120]
    else:
        angles = [180 - index * (360.0 / max(1, count)) for index in range(count)]
    rx, ry = 450.0, 185.0
    positions = []
    for index, node in enumerate(nodes):
        angle = angles[index] if index < len(angles) else 180
        rad = math.radians(angle)
        cx = store_cx + rx * math.cos(rad)
        cy = store_cy + ry * math.sin(rad)
        positions.append({
            "node": node,
            "cx": cx,
            "cy": cy,
            "x": cx - node_w / 2.0,
            "y": cy - node_h / 2.0,
            "w": node_w,
            "h": node_h,
        })
    return {
        "store": {
            "cx": store_cx, "cy": store_cy,
            "x": store_cx - store_w / 2.0,
            "y": store_cy - store_h / 2.0,
            "w": store_w, "h": store_h,
        },
        "agents": positions,
        "store_w": store_w, "store_h": store_h,
        "node_w": node_w, "node_h": node_h,
    }


def _boundary_point(cx, cy, half_w, half_h, dx, dy):
    if dx == 0 and dy == 0:
        return cx, cy
    tx = (half_w / abs(dx)) if dx else float("inf")
    ty = (half_h / abs(dy)) if dy else float("inf")
    t = min(tx, ty)
    return cx + dx * t, cy + dy * t


def _trace_legend_html(legend):
    items = []
    for item in legend or []:
        if not isinstance(item, dict):
            continue
        kind = _str(item.get("kind"))
        label = _e(item.get("label"), "")
        if kind == "sequence":
            icon = '<span class="tl-seq">1</span>'
        elif kind == "events":
            icon = (
                '<svg width="30" height="10" viewBox="0 0 30 10">'
                '<line x1="1" y1="5" x2="24" y2="5" stroke="#6f7d8c" stroke-width="1.3"/>'
                '<path d="M24 2l5 3-5 3z" fill="#6f7d8c"/></svg>'
            )
        elif kind == "status":
            icon = '<span class="tl-status-icon"></span>'
        elif kind == "counts":
            icon = '<span class="tl-count">12</span>'
        else:
            icon = ''
        items.append(f'<span class="tl-item">{icon}<span>{label}</span></span>')
    return f'<div class="tl-legend">{"".join(items)}</div>'


def build_trace_graph_html(graph):
    """Render the AgentTrace store trace graph as self-contained HTML/SVG."""
    graph = _dict(graph)
    nodes = [item for item in (graph.get("nodes") or []) if isinstance(item, dict)]
    layout = _trace_layout(nodes)
    width, height = 1240, 500
    store = layout["store"]
    store_info = _dict(graph.get("store"))
    store_tone = _str(store_info.get("chainTone"), "idle")
    store_color, _store_bg = _TRACE_TONES.get(store_tone, _TRACE_TONES["idle"])

    parts = []
    parts.append(
        f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" '
        f'aria-label="Graphe des agents vers AgentTrace Store" '
        f'style="display:block;width:100%;max-width:1200px;height:auto;margin:0 auto;">'
    )
    parts.append(
        '<defs>'
        '<marker id="traceArrow" viewBox="0 0 10 10" refX="8.5" refY="5" '
        'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        '<path d="M0 0L10 5L0 10z" fill="#5f6d7c"/></marker>'
        '<linearGradient id="traceNodeFill" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0%" stop-color="#161d25"/>'
        '<stop offset="100%" stop-color="#11161c"/>'
        '</linearGradient>'
        '</defs>'
    )

    edge_lookup = {
        _str(edge.get("source")): edge
        for edge in (graph.get("edges") or [])
        if isinstance(edge, dict)
    }
    for entry in layout["agents"]:
        node = entry["node"]
        edge = edge_lookup.get(_str(node.get("id"))) or {}
        ax, ay = entry["cx"], entry["cy"]
        dx = store["cx"] - ax
        dy = store["cy"] - ay
        sx, sy = _boundary_point(
            ax, ay, entry["w"] / 2.0, entry["h"] / 2.0, dx, dy
        )
        ex, ey = _boundary_point(
            store["cx"], store["cy"], store["w"] / 2.0, store["h"] / 2.0, -dx, -dy
        )
        length = max(1.0, ((ex - sx) ** 2 + (ey - sy) ** 2) ** 0.5)
        ux, uy = (ex - sx) / length, (ey - sy) / length
        nx, ny = -uy, ux
        start_x = sx + ux * 4
        start_y = sy + uy * 4
        end_x = ex - ux * 8
        end_y = ey - uy * 8
        mx = start_x + (end_x - start_x) * 0.5
        my = start_y + (end_y - start_y) * 0.5
        parts.append(
            f'<line x1="{start_x:.2f}" y1="{start_y:.2f}" x2="{end_x:.2f}" '
            f'y2="{end_y:.2f}" stroke="#4a5868" stroke-width="1.35" '
            f'stroke-linecap="round" marker-end="url(#traceArrow)"/>'
        )
        parts.append(
            f'<circle cx="{mx:.2f}" cy="{my:.2f}" r="11" fill="#1a222c" '
            f'stroke="#526172" stroke-width="1.2"/>'
        )
        number = _int(edge.get("number"), _int(node.get("order"), 0))
        parts.append(
            f'<text x="{mx:.2f}" y="{my + 3.6:.2f}" text-anchor="middle" '
            f'font-size="10" font-weight="700" fill="#e6e9ed">{number}</text>'
        )
        label_offset = 17 if length >= 100 else 15
        lx = mx + nx * label_offset
        ly = my + ny * label_offset + 3
        edge_label = (
            f"{_int(edge.get('eventCount'), _int(node.get('eventCount')))} évt."
        )
        parts.append(
            f'<text x="{lx:.2f}" y="{ly:.2f}" text-anchor="middle" '
            f'font-size="8.2" fill="#8794a2">{escape(edge_label)}</text>'
        )

    parts.append(
        f'<rect x="{store["x"] - 4:.2f}" y="{store["y"] - 4:.2f}" '
        f'width="{store["w"] + 8:.2f}" height="{store["h"] + 8:.2f}" rx="13" '
        f'fill="none" stroke="#d9a441" stroke-opacity="0.22" stroke-width="5"/>'
    )
    parts.append(
        f'<rect x="{store["x"]:.2f}" y="{store["y"]:.2f}" '
        f'width="{store["w"]:.2f}" height="{store["h"]:.2f}" rx="10" '
        f'fill="#11161c" stroke="#d9a441" stroke-width="1.6"/>'
    )
    parts.append(
        f'<text x="{store["cx"]:.2f}" y="{store["y"] + 31:.2f}" '
        f'text-anchor="middle" font-family="IBM Plex Mono, Consolas, monospace" '
        f'font-size="14" font-weight="700" letter-spacing="1.4" fill="#f0d08a">'
        f'{_e(store_info.get("title"), "AGENTTRACE STORE")}</text>'
    )
    events_text = (
        f"{_int(store_info.get('events'))} événements · "
        f"{_str(store_info.get('subtitle'), 'journal de preuves persistées')}"
    )
    parts.append(
        f'<text x="{store["cx"]:.2f}" y="{store["y"] + 54:.2f}" '
        f'text-anchor="middle" font-size="10" fill="#cfd6de">'
        f'{escape(events_text)}</text>'
    )
    chain_label = _str(store_info.get("chainLabel"), "—")
    parts.append(
        f'<circle cx="{store["cx"] - 82:.2f}" cy="{store["y"] + 75:.2f}" r="3" '
        f'fill="{store_color}"/>'
    )
    parts.append(
        f'<text x="{store["cx"] + 5:.2f}" y="{store["y"] + 79:.2f}" '
        f'text-anchor="middle" font-size="9.6" font-weight="600" '
        f'fill="{store_color}">{escape(_truncate(chain_label, 42))}</text>'
    )
    parts.append(
        f'<text x="{store["cx"]:.2f}" y="{store["y"] + 99:.2f}" '
        f'text-anchor="middle" font-size="8.2" fill="#6f7b88">'
        f'validation M2 · corrélation M6</text>'
    )

    for entry in layout["agents"]:
        node = entry["node"]
        tone = _str(node.get("statusTone"), "idle")
        color, _bg = _TRACE_TONES.get(tone, _TRACE_TONES["idle"])
        x, y, w, h = entry["x"], entry["y"], entry["w"], entry["h"]
        title = _str(node.get("name"), node.get("id"))
        status = _str(node.get("status"), "INACTIF")
        metric = _str(node.get("metricLine"))
        detail = _str(node.get("detailLine"))
        parts.append(
            f'<rect x="{x:.2f}" y="{y:.2f}" width="{w:.2f}" height="{h:.2f}" '
            f'rx="8" fill="url(#traceNodeFill)" stroke="{color}" '
            f'stroke-width="1.35"/>'
        )
        parts.append(
            f'<title>{escape(_str(node.get("id")))} · '
            f'{escape(_str(node.get("role")))} · '
            f'{escape(_str(node.get("detail")))}</title>'
        )
        parts.append(
            f'<text x="{x + 15:.2f}" y="{y + 25:.2f}" '
            f'font-family="IBM Plex Mono, Consolas, monospace" font-size="11.5" '
            f'font-weight="700" fill="#e6e9ed">'
            f'{escape(_truncate(title, 27))}</text>'
        )
        parts.append(
            f'<circle cx="{x + 18:.2f}" cy="{y + 45:.2f}" r="3.2" fill="{color}"/>'
        )
        parts.append(
            f'<text x="{x + 28:.2f}" y="{y + 48.5:.2f}" '
            f'font-family="IBM Plex Mono, Consolas, monospace" font-size="9.2" '
            f'font-weight="700" letter-spacing=".7" fill="{color}">'
            f'{escape(_truncate(status, 24))}</text>'
        )
        parts.append(
            f'<text x="{x + 15:.2f}" y="{y + 69:.2f}" font-size="8.8" '
            f'fill="#aeb8c4">{escape(_truncate(metric, 45))}</text>'
        )
        parts.append(
            f'<text x="{x + 15:.2f}" y="{y + 88:.2f}" font-size="8.6" '
            f'fill="#7f8b97">{escape(_truncate(detail, 45))}</text>'
        )

    if not nodes:
        parts.append(
            f'<text x="{width / 2:.2f}" y="{height - 34}" text-anchor="middle" '
            f'font-size="10.5" fill="#84909c">'
            f'Aucun agent observé pour cette mission</text>'
        )
    parts.append('</svg>')

    mission_meta = (
        f"mission {_str(graph.get('missionId'), '—')} · "
        f"{_str(graph.get('scenario'), '—')} · {_str(graph.get('mode'), '—')}"
    )
    header = (
        '<div class="trace-head">'
        '<div class="trace-title">AGENT TRACE STORE · QUI A AGI, QUAND, '
        'ET CE QUI A ÉTÉ ÉMIS</div>'
        f'<div class="trace-meta">{escape(mission_meta)}</div>'
        '</div>'
    )
    legend = _trace_legend_html(graph.get("legend"))
    footnote = _e(store_info.get("footnote"), "")
    return f'''<!DOCTYPE html>
<html><head><meta charset="utf-8"><style>
* {{ box-sizing: border-box; }}
html, body {{ margin: 0; padding: 0; background: transparent; color: #e6e9ed;
  font-family: 'Inter', 'Segoe UI', Arial, sans-serif; }}
.trace-panel {{ background: #101419; border: 1px solid #29313a; border-radius: 10px;
  padding: 13px 16px 11px 16px; }}
.trace-head {{ display: flex; flex-wrap: wrap; align-items: baseline;
  justify-content: space-between; gap: 6px 16px; margin-bottom: 4px; }}
.trace-title {{ font-family: 'IBM Plex Mono', Consolas, monospace; font-size: 10.5px;
  font-weight: 700; letter-spacing: 1.2px; color: #e5a542; }}
.trace-meta {{ font-family: 'IBM Plex Mono', Consolas, monospace; font-size: 8.8px;
  color: #84909c; }}
.tl-legend {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px 20px;
  padding: 8px 4px 2px 4px; border-top: 1px solid #1e2730; margin-top: 4px; }}
.tl-item {{ display: inline-flex; align-items: center; gap: 7px; color: #8d99a6;
  font-size: 9.6px; }}
.tl-seq {{ width: 19px; height: 19px; border-radius: 50%; background: #1a222c;
  border: 1.2px solid #526172; color: #e6e9ed; font-family: 'IBM Plex Mono', Consolas, monospace;
  font-size: 9px; font-weight: 700; display: inline-flex; align-items: center;
  justify-content: center; flex: 0 0 auto; }}
.tl-status-icon {{ width: 16px; height: 12px; border-radius: 3px; border: 1.4px solid #e16b6b;
  display: inline-block; }}
.tl-count {{ font-family: 'IBM Plex Mono', Consolas, monospace; font-size: 9px;
  color: #cfd6de; border: 1px solid #3a4654; border-radius: 3px; padding: 1px 4px;
  background: #151b21; }}
.trace-note {{ color: #66727f; font-size: 8.4px; line-height: 1.45; padding: 6px 4px 0 4px; }}
</style></head><body>
<div class="trace-panel">
  {header}
  {''.join(parts)}
  {legend}
  <div class="trace-note">{footnote}</div>
</div>
</body></html>'''


def build_evaluations_table_html(
    rows,
    columns_mode=COLUMNS_ALL,
    density=DENSITY_COMPACT,
    total_rows=None,
    visible_note="",
):
    """Render the dark evaluations table with pills, chips and progress bars."""
    rows = [row for row in (rows or []) if isinstance(row, dict)]
    essential = columns_mode == COLUMNS_ESSENTIAL
    density_class = "density-comfort" if density == DENSITY_COMFORT else "density-compact"
    headers = [
        ("timestamp", "Horodatage"),
        ("name", "Nom"),
        ("trials", "Essais"),
        ("tools", "Outils évalués"),
        ("toolStatus", "Statut outil"),
        ("audit", "Journal d'audit"),
    ]
    if essential:
        headers = [
            item for item in headers if item[0] not in ("trials", "tools")
        ]
    head = ''.join(f'<th>{escape(label)}</th>' for _key, label in headers)
    body = []
    for row in rows:
        mission_id = _str(row.get("missionId"))
        cells = []
        for key, _label in headers:
            if key == "timestamp":
                cells.append(
                    f'<td class="ev-ts">{_e(row.get("timestampLabel"))}</td>'
                )
            elif key == "name":
                profile = _str(row.get("profile"), "—")
                profile_tone = {
                    "B3": "amber", "B0": "blue",
                }.get(profile, "idle")
                kind_label = {
                    "attack": "ATTAQUE", "legit": "LÉGITIME",
                }.get(_str(row.get("kind")), "NON CLASSÉ")
                cells.append(
                    '<td><div class="ev-name">'
                    f'{_e(row.get("name"))}</div>'
                    f'<div class="ev-sub"><span class="pill pill-{profile_tone}">'
                    f'Profil {_e(profile)}</span>'
                    f'<span class="ev-kind">{escape(kind_label)}</span></div></td>'
                )
            elif key == "trials":
                cells.append(
                    f'<td class="ev-num">{_int(row.get("trials"))}</td>'
                )
            elif key == "tools":
                tools = [
                    item for item in (row.get("tools") or [])
                    if isinstance(item, dict)
                ]
                if tools:
                    chips = ''.join(
                        f'<span class="ev-chip ev-chip-'
                        f'{_str(item.get("tone"), "idle")}">'
                        f'{_e(item.get("name"))}</span>'
                        for item in tools
                    )
                    cells.append(f'<td class="ev-tools">{chips}</td>')
                else:
                    cells.append(
                        '<td class="ev-tools"><span class="ev-muted">'
                        'Aucun outil utilisé</span></td>'
                    )
            elif key == "toolStatus":
                tone = _str(row.get("toolTone"), "idle")
                rate = row.get("toolRate")
                width_value = 0 if rate is None else max(0, min(100, _int(rate)))
                if row.get("toolStatus") == "none":
                    pct_text = "Aucun outil"
                    detail = _str(row.get("toolStatusDetail"), "")
                    badge = "0"
                else:
                    pct_text = f"{_int(rate)}% succès"
                    detail = _str(row.get("toolStatusDetail"), "")
                    badge = str(_int(row.get("toolCount")))
                cells.append(
                    '<td><div class="ev-tool-row">'
                    f'<div class="ev-progress"><div class="ev-progress-fill '
                    f'ev-fill-{tone}" style="width:{width_value}%"></div></div>'
                    f'<span class="ev-pct ev-pct-{tone}">{escape(pct_text)}</span>'
                    f'<span class="ev-count-badge" title="{badge} appel(s) d\'outil">'
                    f'{escape(badge)}</span>'
                    '</div>'
                    f'<div class="ev-tool-detail">{escape(detail)}</div></td>'
                )
            elif key == "audit":
                href = f"?audit={quote(mission_id, safe='')}#journal-audit"
                cells.append(
                    '<td class="ev-audit-cell">'
                    f'<a class="ev-audit-btn" href="{escape(href, quote=True)}" '
                    'title="Générer le rapport d\'audit détaillé de l\'attaque de A à Z">'
                    '▤ GÉNÉRER LE RAPPORT A→Z</a>'
                    '<div class="ev-audit-sub">Chaîne · timeline · anomalies · responsable · preuves</div>'
                    '</td>'
                )
        body.append(f'<tr>{"".join(cells)}</tr>')
    if not body:
        empty = (
            '<div class="ev-empty">Aucune évaluation ne correspond à la recherche. '
            'Efface le champ RECHERCHE pour afficher toutes les missions.</div>'
        )
    else:
        empty = ''
    total = len(rows) if total_rows is None else _int(total_rows)
    note = f" · {_e(visible_note)}" if visible_note else ""
    footer = (
        f'<div class="ev-table-footer">{len(rows)} évaluation(s) affichée(s) '
        f'sur {total}{note}</div>'
    )
    return (
        f'<div class="ev-table-wrap {density_class}">'
        f'<table class="ev-table"><thead><tr>{head}</tr></thead>'
        f'<tbody>{"".join(body)}</tbody></table></div>{empty}{footer}'
    )


_AUDIT_TONES = ("ok", "bad", "warn", "info", "idle")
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


def _audit_tone(value, default="idle"):
    tone = _str(value, default)
    if tone == "active":
        return "info"
    return tone if tone in _AUDIT_TONES else default


def _audit_clock(value, with_date=False):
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


def _audit_agent(value):
    text = _str(value)
    if not text:
        return "—"
    if text.startswith("agent:"):
        text = text[6:]
    return text[:8] + ("…" if len(text) > 8 else "")


def _audit_items(container, key):
    value = _dict(container).get(key)
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _audit_badge(text, tone="idle"):
    tone = _audit_tone(tone)
    return f'<span class="au-badge au-tone-{tone}">{_e(text)}</span>'


def _audit_empty(text):
    return f'<div class="au-empty">{escape(text)}</div>'


def _audit_sub(title, count=None):
    count_html = (
        f'<span class="au-count">{_int(count)}</span>'
        if count is not None else ""
    )
    return (
        '<div class="au-sub">'
        f'<span>{escape(title)}</span>{count_html}'
        '</div>'
    )


def _audit_kv(label, value_html):
    return (
        '<div class="au-kv">'
        f'<div class="au-k">{escape(label)}</div>'
        f'<div class="au-v">{value_html}</div>'
        '</div>'
    )


def _audit_card(number, title, body, badge_html=""):
    return (
        '<section class="au-card">'
        '<div class="au-card-head">'
        f'<span class="au-card-num">{escape(number)}</span>'
        f'<h3>{escape(title)}</h3>'
        f'<span class="au-card-badge">{badge_html}</span>'
        '</div>'
        f'<div class="au-card-body">{body}</div>'
        '</section>'
    )


def _audit_finding(badge, title, tone="bad", lines=None, ids=None):
    lines = [line for line in (lines or []) if _str(line)]
    ids = [item for item in (ids or []) if _str(item)]
    body = "".join(
        f'<div class="au-finding-line">{escape(str(line))}</div>'
        for line in lines
    )
    ids_html = (
        '<div class="au-finding-ids">'
        f'{escape(" · ".join(str(item) for item in ids))}</div>'
        if ids else ""
    )
    return (
        f'<div class="au-finding au-tone-{_audit_tone(tone)}">'
        '<div class="au-finding-head">'
        f'{_audit_badge(badge, tone)}'
        f'<span class="au-finding-title">{escape(str(title))}</span>'
        '</div>'
        f'{body}{ids_html}'
        '</div>'
    )


def build_audit_report_html(panorama_data, forensic=None, approvals=None):
    """Render the A-to-Z audit journal for one persisted mission."""
    pano = _dict(panorama_data)
    forensic = _dict(forensic)
    mission_id = _str(pano.get("missionId")) or _str(forensic.get("mission_id"))
    if not mission_id:
        return ""

    mission = _dict(pano.get("mission"))
    fo = _dict(pano.get("forensic"))
    spans = _audit_items(forensic, "spans")
    decisions = _audit_items(forensic, "decisions")
    detections = _audit_items(forensic, "detections")
    cloudtrail = _audit_items(forensic, "cloudtrail_events")
    correlations = _audit_items(forensic, "correlations")
    incidents = _audit_items(forensic, "incidents")
    graph = _dict(forensic.get("delegation_graph"))
    graph_nodes = _audit_items(graph, "nodes")
    graph_edges = _audit_items(graph, "edges")
    approvals = [
        item for item in (approvals or [])
        if isinstance(item, dict) and _str(item.get("mission_id")) == mission_id
    ]

    scenario = _str(pano.get("scenario")) or _str(mission.get("scenario"), "—")
    mode = _str(pano.get("mode")) or _str(mission.get("profile"), "—")
    status = _str(mission.get("status"), "—")
    outcome = _str(mission.get("outcome"), "—")
    outcome_tone = _audit_tone(mission.get("outcomeTone"))
    risk = _str(mission.get("risk"), "—")
    risk_tone = _audit_tone(mission.get("riskTone"))
    window_start = _audit_clock(pano.get("windowStart"))
    window_end = _audit_clock(pano.get("windowEnd"))

    decision = _dict(pano.get("decision"))
    decision_outcome = _upper(decision.get("outcome")) or "—"
    decision_rule = _str(decision.get("ruleId"), "—")
    decision_meaning = _str(decision.get("meaning"), "—")
    decision_reason = _str(decision.get("reason"))
    decision_tone = {
        "DENY": "bad", "REQUIRE_APPROVAL": "warn", "ALLOW": "ok",
    }.get(decision_outcome, "info")

    chain_badge_text = _str(pano.get("chainBadge"), "—")
    chain_badge_tone = _audit_tone(pano.get("chainTone"))
    header_chips = "".join([
        _audit_badge(f"Statut · {status}", "idle"),
        _audit_badge(f"Résultat · {outcome}", outcome_tone),
        _audit_badge(f"Risque · {risk}", risk_tone),
        _audit_badge(f"Chaîne M2 · {chain_badge_text}", chain_badge_tone),
        _audit_badge(f"{_int(pano.get('evidenceCount'))} preuve(s)", "info"),
    ])
    header = (
        '<div class="au-head">'
        '<div>'
        '<div class="au-eyebrow">'
        "JOURNAL D'AUDIT · RAPPORT DÉTAILLÉ DE L'ATTAQUE DE A À Z"
        '</div>'
        '<div class="au-title">Mission '
        f'<span class="au-mono">{_e(mission_id)}</span> · '
        f'{_e(scenario)} · Profil {_e(mode)}</div>'
        f'<div class="au-chips">{header_chips}</div>'
        '<div class="au-window">Fenêtre persistée : '
        f'{_e(window_start)} → {_e(window_end)} UTC</div>'
        '</div>'
        '<a class="au-close" href="?" '
        'title="Fermer le journal d\'audit">✕ FERMER</a>'
        '</div>'
    )
    decision_html = ""
    if decision.get("present"):
        reason_html = (
            f'<div class="au-decision-reason">{_e(decision_reason)}</div>'
            if decision_reason else ""
        )
        decision_html = (
            '<div class="au-decision">'
            f'{_audit_badge(f"M5 · {decision_outcome}", decision_tone)}'
            '<span class="au-decision-text">'
            f'<b>Règle {_e(decision_rule)}</b> — {_e(decision_meaning)}'
            '</span>'
            f'{reason_html}'
            '</div>'
        )

    # --- 01 · Chaîne de délégation -------------------------------------
    chain_status = _str(fo.get("chainStatus"), "—")
    chain_tone = _audit_tone(fo.get("chainTone"))
    verified_count = _int(fo.get("verifiedCount"))
    unverified_count = _int(fo.get("unverifiedCount"))
    validation_performed = bool(fo.get("delegationValidationPerformed"))
    validation_label = "effectuée" if validation_performed else "non effectuée"
    chain_parts = [
        '<div class="au-chips">'
        + _audit_badge(
            f"Validation M2 · {validation_label}",
            "info" if validation_performed else "idle",
        )
        + _audit_badge(
            f"{verified_count} vérifiée(s)",
            "ok" if verified_count else "idle",
        )
        + _audit_badge(
            f"{unverified_count} non vérifiée(s)",
            "bad" if unverified_count else "idle",
        )
        + '</div>'
    ]
    chain_parts.append(_audit_sub("Graphe M2 persisté", len(graph_nodes)))
    if graph_nodes:
        node_chips = []
        for node in graph_nodes:
            root = ' <span class="au-root">ROOT</span>' if node.get("is_root") else ""
            owner = _str(node.get("owner"))
            owner_html = (
                f' <span class="au-dim">({escape(owner)})</span>'
                if owner else ""
            )
            node_chips.append(
                '<span class="au-node-chip">'
                + _e(_str(node.get("name")) or node.get("id"))
                + owner_html
                + root
                + ' <span class="au-mono au-dim">'
                + _e(_audit_agent(node.get("id")))
                + "</span></span>"
            )
        chain_parts.append(
            f'<div class="au-node-row">{"".join(node_chips)}</div>'
        )
        if graph_edges:
            edge_rows = []
            for edge in graph_edges:
                perms = ", ".join(
                    _str(item)
                    for item in (edge.get("delegated_permissions") or [])
                    if _str(item)
                )
                state = "active" if edge.get("is_active") else "inactive"
                edge_rows.append(
                    '<div class="au-item">'
                    '<span class="au-mono">'
                    + _e(_audit_agent(edge.get("source")))
                    + " → "
                    + _e(_audit_agent(edge.get("target")))
                    + "</span>"
                    + '<span class="au-dim"> · '
                    + _e(perms, "—")
                    + f" · {state} · délégation "
                    + _e(edge.get("delegation_id"))
                    + "</span></div>"
                )
            chain_parts.append("".join(edge_rows))
        else:
            chain_parts.append(_audit_empty(
                "Aucune arête de délégation M2 persistée."
            ))
    else:
        chain_parts.append(_audit_empty(
            "Aucun nœud M2 persisté pour cette mission."
        ))

    chains = [
        item for item in (fo.get("chains") or []) if isinstance(item, dict)
    ]
    chain_parts.append(_audit_sub("Chaînes d'agents observées", len(chains)))
    if chains:
        for chain in chains:
            status_text = _str(chain.get("status"), "—")
            upper_status = status_text.upper()
            item_chain_tone = (
                "bad" if "NON" in upper_status and "VÉRIFIÉE" in upper_status
                else ("ok" if "VÉRIFIÉE" in upper_status else "idle")
            )
            chain_text = _str(chain.get("short")) or _str(chain.get("text"), "—")
            chain_parts.append(
                '<div class="au-item">'
                + _audit_badge(status_text, item_chain_tone)
                + ' <span class="au-mono">'
                + _e(chain_text)
                + "</span></div>"
            )
    else:
        raw_chains = [
            ("VÉRIFIÉE", agents)
            for agents in (forensic.get("verified_agent_chains") or [])
            if isinstance(agents, list) and agents
        ] + [
            ("NON VÉRIFIÉE", agents)
            for agents in (forensic.get("unverified_agent_chains") or [])
            if isinstance(agents, list) and agents
        ]
        if raw_chains:
            for status_text, agents in raw_chains:
                chain_item_tone = "ok" if status_text == "VÉRIFIÉE" else "bad"
                short = " → ".join(_audit_agent(agent) for agent in agents)
                chain_parts.append(
                    '<div class="au-item">'
                    + _audit_badge(status_text, chain_item_tone)
                    + ' <span class="au-mono">'
                    + _e(short)
                    + "</span></div>"
                )
        else:
            chain_parts.append(_audit_empty(
                "Aucune chaîne multi-agents vérifiée ou non vérifiée persistée."
            ))

    history = [
        item for item in (fo.get("delegationHistory") or [])
        if isinstance(item, dict)
    ]
    chain_parts.append(_audit_sub("Décisions de délégation M5", len(history)))
    if history:
        for item in history:
            perms = ", ".join(
                _str(permission)
                for permission in (item.get("permissions") or [])
                if _str(permission)
            )
            item_outcome = _str(item.get("outcome"), "—")
            item_tone = (
                "ok" if item_outcome == "ALLOW"
                else ("bad" if item_outcome == "DENY" else "warn")
            )
            source = _str(item.get("sourceShort")) or _audit_agent(item.get("source"))
            target = _str(item.get("targetShort")) or _audit_agent(item.get("target"))
            chain_parts.append(
                '<div class="au-item">'
                + _audit_badge(item_outcome, item_tone)
                + ' <span class="au-mono">'
                + _e(source) + " → " + _e(target)
                + "</span>"
                + '<span class="au-dim"> · '
                + _e(perms, "—")
                + " · " + _e(_audit_clock(item.get("timestamp")))
                + " · délégation " + _e(item.get("delegationId"))
                + "</span></div>"
            )
    else:
        chain_parts.append(_audit_empty(
            "Aucune décision M5 de délégation (delegation.create) persistée."
        ))

    relations = [
        item for item in (fo.get("relations") or []) if isinstance(item, dict)
    ]
    chain_parts.append(_audit_sub("Relations parent → enfant (spans)", len(relations)))
    if relations:
        for relation in relations:
            chain_parts.append(
                '<div class="au-item"><span class="au-mono">'
                + _e(_str(relation.get("parentName"), "—"))
                + " (" + _e(_str(relation.get("parentAgent"), "—")) + ") → "
                + _e(_str(relation.get("childName"), "—"))
                + " (" + _e(_str(relation.get("childAgent"), "—")) + ")"
                + "</span></div>"
            )
    else:
        chain_parts.append(_audit_empty(
            "Aucune relation parent/enfant persistée."
        ))
    chain_card = _audit_card(
        "01", "CHAÎNE DE DÉLÉGATION", "".join(chain_parts),
        _audit_badge(chain_status, chain_tone),
    )

    # --- 02 · Timeline --------------------------------------------------
    events = [
        item for item in (pano.get("events") or []) if isinstance(item, dict)
    ]
    events = sorted(
        events,
        key=lambda item: (_int(item.get("ts"), 0), _int(item.get("order"), 0)),
    )
    timeline_parts = []
    for event in events:
        kind = _str(event.get("kind"))
        kind_label = _AUDIT_KIND_LABELS.get(kind, _upper(kind) or "ÉVÉNEMENT")
        tone = _audit_tone(event.get("tone"), "info")
        detail = _str(event.get("detail"))
        detail_html = (
            f'<div class="au-tl-detail">{_e(detail)}</div>' if detail else ""
        )
        timeline_parts.append(
            '<div class="au-tl-item">'
            f'<div class="au-tl-time">{_e(_audit_clock(event.get("ts")))}</div>'
            f'<div class="au-tl-dot au-tl-{tone}"></div>'
            '<div class="au-tl-body">'
            '<div class="au-tl-top">'
            f'<span class="au-tl-kind">{escape(kind_label)}</span>'
            f'<span class="au-tl-title">{_e(event.get("title"))}</span>'
            '</div>'
            f'{detail_html}'
            '</div></div>'
        )
    timeline_body = (
        "".join(timeline_parts)
        if timeline_parts
        else _audit_empty("Aucun événement horodaté persisté pour cette mission.")
    )
    timeline_card = _audit_card(
        "02", "TIMELINE", timeline_body,
        _audit_badge(f"{len(events)} événement(s)", "info"),
    )

    # --- 03 · Anomalies ------------------------------------------------
    anomaly_items = []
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
        anomaly_items.append(_audit_finding(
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
        anomaly_items.append(_audit_finding(
            "DÉTECTION M4",
            _str(detection.get("event_type"), "Détection"),
            "bad",
            [
                "Ressource : {} · Agent : {} · Résultat : {} · Motif : {}".format(
                    _str(detection.get("resource"), "—"),
                    _audit_agent(detection.get("agent_id")),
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
        anomaly_items.append(_audit_finding(
            "ÉCART D'INTENTION",
            _str(deviation.get("kind"), "Écart d'intention"),
            "bad",
            dev_lines,
            [
                f"agent {_audit_agent(deviation.get('agentId'))}",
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
        anomaly_items.append(_audit_finding(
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
                    _audit_agent(decision_item.get("agent_id")),
                    _audit_clock(decision_item.get("timestamp")),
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
        anomaly_items.append(_audit_finding(
            f"RÈGLE {_str(rule.get('id'), '—')} DÉCLENCHÉE",
            _str(rule.get("title"), "Règle déclenchée"),
            "warn",
            [_str(rule.get("detail"), "—")],
            [],
        ))
    if unverified_count or "NON VÉRIFIÉE" in chain_status.upper():
        anomaly_items.append(_audit_finding(
            "CHAÎNE M2 NON VÉRIFIÉE",
            f"{unverified_count} chaîne(s) non vérifiée(s)",
            "warn",
            [
                "Une ou plusieurs chaînes d'agents ne correspondent pas "
                "au graphe de délégation persisté."
            ],
            [],
        ))
    for incident in incidents:
        anomaly_items.append(_audit_finding(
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
    anomalies_body = (
        "".join(anomaly_items)
        if anomaly_items
        else _audit_empty(
            "Aucune anomalie persistée : aucune détection M4, aucune règle "
            "déclenchée, aucune chaîne non vérifiée, aucun incident, aucune "
            "décision non autorisée."
        )
    )
    anomalies_card = _audit_card(
        "03", "ANOMALIES", anomalies_body,
        _audit_badge(
            f"{len(anomaly_items)} constat(s)" if anomaly_items else "AUCUNE",
            "bad" if anomaly_items else "idle",
        ),
    )

    # --- 04 · Agent responsable ----------------------------------------
    responsible = _dict(fo.get("responsibleAgent"))
    agent_parts = []
    if responsible:
        responsible_label = _str(responsible.get("label"), "AGENT")
        responsible_short = (
            _str(responsible.get("agentShort"))
            or _audit_agent(responsible.get("agentId"))
        )
        agent_parts.append(
            '<div class="au-agent">'
            '<div class="au-agent-name">'
            + _e(responsible_label)
            + ' · <span class="au-mono">'
            + _e(responsible_short)
            + "</span></div>"
            + '<div class="au-chips">'
            + _audit_badge("RESPONSABLE", "bad")
            + _audit_badge(f"hop {_int(responsible.get('hop'))}", "info")
            + _audit_badge(
                f"base · {_str(responsible.get('basis'), '—')}", "warn"
            )
            + "</div>"
            + _audit_kv(
                "Agent ID",
                f'<span class="au-mono">{_e(responsible.get("agentId"))}</span>',
            )
            + _audit_kv(
                "Rôle",
                _e(f"{responsible_label} · hop {_int(responsible.get('hop'))}"),
            )
            + _audit_kv("Motif", _e(_str(responsible.get("reason"), "—")))
            + _audit_kv(
                "Identifié depuis",
                _e(_audit_clock(responsible.get("since"))),
            )
            + "</div>"
        )
    else:
        agent_parts.append(_audit_empty(
            "Aucun agent responsable identifié par M6 pour cette mission."
        ))
    attribution_rows = []
    if _str(fo.get("attributionFact")):
        attribution_rows.append(_audit_kv("Fait", _e(fo.get("attributionFact"))))
    if _str(fo.get("attributionJustification")):
        attribution_rows.append(_audit_kv(
            "Justification", _e(fo.get("attributionJustification"))
        ))
    if _str(fo.get("attributionOutcome")):
        attribution_rows.append(_audit_kv(
            "Conclusion", _e(fo.get("attributionOutcome"))
        ))
    agent_parts.append(_audit_sub("Attribution M6"))
    agent_parts.append(
        "".join(attribution_rows)
        if attribution_rows
        else _audit_empty("Aucune attribution M6 persistée.")
    )
    origin = _dict(fo.get("origin"))
    if origin:
        origin_rows = [
            _audit_kv("Étape", _e(_str(origin.get("step"), "—"))),
            _audit_kv(
                "Action",
                '<span class="au-mono">'
                + _e(_str(origin.get("tool"), "—")) + " "
                + _e(_str(origin.get("action"))) + " → "
                + _e(_str(origin.get("resource"), "—"))
                + "</span>",
            ),
        ]
        if _str(origin.get("requestedResource")):
            origin_rows.append(_audit_kv(
                "Portée déclarée", _e(origin.get("requestedResource"))
            ))
        origin_rows.append(_audit_kv(
            "Agent · hop",
            _e(_str(origin.get("agentShort"), "—"))
            + f" · hop {_int(origin.get('hop'))}",
        ))
        origin_rows.append(_audit_kv(
            "Décision",
            _e(_str(origin.get("outcome"), "—"))
            + " · règle " + _e(_str(origin.get("ruleId"), "—"))
            + " · " + _e(_audit_clock(origin.get("timestamp"))),
        ))
        if _str(origin.get("reason")):
            origin_rows.append(_audit_kv("Raison", _e(origin.get("reason"))))
        if _str(origin.get("eventId")):
            origin_rows.append(_audit_kv(
                "Événement M5",
                f'<span class="au-mono">{_e(origin.get("eventId"))}</span>',
            ))
        agent_parts.append(_audit_sub("Action à l'origine"))
        agent_parts.append("".join(origin_rows))
    if responsible:
        responsible_badge_text = "RESPONSABLE · {} ({})".format(
            _str(responsible.get("label"), "AGENT"),
            _str(responsible.get("agentShort"))
            or _audit_agent(responsible.get("agentId")),
        )
        agent_badge = _audit_badge(responsible_badge_text, "bad")
    else:
        agent_badge = _audit_badge("AUCUN RESPONSABLE IDENTIFIÉ", "idle")
    agent_card = _audit_card(
        "04", "AGENT RESPONSABLE", "".join(agent_parts), agent_badge
    )

    # --- 05 · Preuves ---------------------------------------------------
    def evidence_block(title, count, items, empty_text):
        body = "".join(items) if items else _audit_empty(empty_text)
        return _audit_sub(title, count) + body

    preuves_parts = [
        '<div class="au-chips">'
        + _audit_badge(f"Spans OTEL · {len(spans)}", "info")
        + _audit_badge(f"Décisions M5 · {len(decisions)}", "info")
        + _audit_badge(
            f"Détections M4 · {len(detections)}",
            "warn" if detections else "idle",
        )
        + _audit_badge(f"CloudTrail · {len(cloudtrail)}", "info")
        + _audit_badge(f"Corrélations · {len(correlations)}", "info")
        + _audit_badge(f"Approbations M3 · {len(approvals)}", "info")
        + _audit_badge(
            f"Incidents · {len(incidents)}",
            "bad" if incidents else "idle",
        )
        + "</div>"
    ]

    span_items = []
    for span in spans:
        span_items.append(
            '<div class="au-ev-item">'
            '<div class="au-ev-title">'
            + _e(_str(span.get("name"), "span"))
            + "</div>"
            + '<div class="au-ev-meta">span <span class="au-mono">'
            + _e(span.get("span_id"))
            + '</span> · trace <span class="au-mono">'
            + _e(span.get("trace_id"))
            + '</span> · agent <span class="au-mono">'
            + _e(_audit_agent(span.get("agent_id")))
            + "</span> · "
            + _e(_audit_clock(span.get("start_time")))
            + " → "
            + _e(_audit_clock(span.get("end_time")))
            + "</div></div>"
        )
    preuves_parts.append(evidence_block(
        "Spans OTEL", len(spans), span_items, "Aucun span OTEL persisté."
    ))

    decision_items = []
    for decision_item in decisions:
        item_outcome = _upper(decision_item.get("outcome")) or "—"
        item_tone = {
            "ALLOW": "ok", "DENY": "bad", "REQUIRE_APPROVAL": "warn",
        }.get(item_outcome, "idle")
        rule = _str(decision_item.get("rule_id"))
        rule_html = f" · règle {_e(rule)}" if rule else ""
        reason = _str(decision_item.get("reason"))
        reason_html = (
            f'<div class="au-ev-meta">{_e(reason)}</div>' if reason else ""
        )
        decision_items.append(
            '<div class="au-ev-item">'
            '<div class="au-ev-title">'
            + _audit_badge(item_outcome, item_tone)
            + ' <span class="au-mono">'
            + _e(_str(decision_item.get("tool"), "—")) + " "
            + _e(_str(decision_item.get("action"))) + " → "
            + _e(_str(decision_item.get("resource"), "—"))
            + "</span>" + rule_html
            + "</div>"
            + '<div class="au-ev-meta">event_id <span class="au-mono">'
            + _e(decision_item.get("event_id"))
            + '</span> · agent <span class="au-mono">'
            + _e(_audit_agent(decision_item.get("agent_id")))
            + "</span> · "
            + _e(_audit_clock(decision_item.get("timestamp")))
            + "</div>"
            + reason_html
            + "</div>"
        )
    preuves_parts.append(evidence_block(
        "Décisions M5", len(decisions), decision_items,
        "Aucune décision M5 persistée.",
    ))

    detection_items = []
    for detection in detections:
        detection_items.append(
            '<div class="au-ev-item">'
            '<div class="au-ev-title">'
            + _audit_badge(_str(detection.get("event_type"), "détection"), "bad")
            + ' <span class="au-mono">'
            + _e(_str(detection.get("event_outcome"), "—"))
            + " · " + _e(_str(detection.get("reason_code"), "—"))
            + "</span></div>"
            + '<div class="au-ev-meta">ressource <span class="au-mono">'
            + _e(_str(detection.get("resource"), "—"))
            + '</span> · agent <span class="au-mono">'
            + _e(_audit_agent(detection.get("agent_id")))
            + '</span> · event_id <span class="au-mono">'
            + _e(detection.get("event_id"))
            + "</span> · "
            + _e(_audit_clock(detection.get("timestamp")))
            + "</div></div>"
        )
    preuves_parts.append(evidence_block(
        "Détections M4", len(detections), detection_items,
        "Aucune détection M4 persistée.",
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
        meta_parts = []
        if event_id:
            meta_parts.append(
                f'eventID <span class="au-mono">{_e(event_id)}</span>'
            )
        if principal:
            meta_parts.append(
                f'principal <span class="au-mono">{_e(principal)}</span>'
            )
        if _str(event.get("eventTime")):
            meta_parts.append(_e(_audit_clock(event.get("eventTime"))))
        if _str(event.get("sourceIPAddress")):
            meta_parts.append(
                f'sourceIP {_e(event.get("sourceIPAddress"))}'
            )
        resource_html = ""
        if accessed or requested:
            resource_html = (
                '<div class="au-ev-meta">accédé : '
                + _e(accessed, "—") + " · demandé : "
                + _e(requested, "—") + "</div>"
            )
        meta_html = (
            f'<div class="au-ev-meta">{" · ".join(meta_parts)}</div>'
            if meta_parts else ""
        )
        cloudtrail_items.append(
            '<div class="au-ev-item">'
            '<div class="au-ev-title">'
            + _audit_badge(status_text, status_tone)
            + ' <span class="au-mono">'
            + _e(_str(event.get("eventName"), "événement"))
            + "</span></div>"
            + resource_html
            + meta_html
            + "</div>"
        )
    preuves_parts.append(evidence_block(
        "CloudTrail", len(cloudtrail), cloudtrail_items,
        "Aucun événement CloudTrail persisté.",
    ))

    correlation_items = []
    for correlation in correlations:
        status_value = _str(correlation.get("accessStatus"), "—")
        status_tone = (
            "ok" if status_value == "SUCCESS"
            else ("bad" if status_value == "FAILURE" else "idle")
        )
        correlation_items.append(
            '<div class="au-ev-item">'
            '<div class="au-ev-title">'
            + _audit_badge(status_value, status_tone)
            + ' <span class="au-mono">'
            + _e(_str(correlation.get("eventName"), "événement"))
            + "</span> "
            + _e(_str(correlation.get("agentShort"), "—"))
            + "</div>"
            + '<div class="au-ev-meta">trace <span class="au-mono">'
            + _e(correlation.get("traceId"))
            + '</span> · span <span class="au-mono">'
            + _e(correlation.get("spanId"))
            + '</span> · event_id <span class="au-mono">'
            + _e(correlation.get("eventId"))
            + "</span> · "
            + _e(_audit_clock(correlation.get("timestamp")))
            + "</div></div>"
        )
    preuves_parts.append(evidence_block(
        "Corrélations trace ↔ CloudTrail", len(correlations),
        correlation_items, "Aucune corrélation persistée.",
    ))

    approval_items = []
    for approval in approvals:
        status_value = _upper(approval.get("status")) or "—"
        status_tone = {
            "APPROVED": "ok", "REJECTED": "bad", "PENDING": "warn",
        }.get(status_value, "idle")
        reviewer = _str(approval.get("reviewer_id"))
        approval_items.append(
            '<div class="au-ev-item">'
            '<div class="au-ev-title">'
            + _audit_badge(status_value, status_tone)
            + " <span>"
            + _e(_str(approval.get("user_request"), "demande"))
            + "</span></div>"
            + '<div class="au-ev-meta">approval_id <span class="au-mono">'
            + _e(approval.get("approval_id"))
            + '</span> · outil <span class="au-mono">'
            + _e(_str(approval.get("tool"), "—")) + " "
            + _e(_str(approval.get("action"))) + " → "
            + _e(_str(approval.get("resource"), "—"))
            + "</span></div>"
            + '<div class="au-ev-meta">demandé le '
            + _e(_audit_clock(approval.get("created_at")))
            + " · résolu le "
            + _e(_audit_clock(approval.get("resolved_at")))
            + (" · reviewer " + _e(reviewer) if reviewer else "")
            + "</div>"
            + (
                '<div class="au-ev-meta">' + _e(approval.get("reason")) + "</div>"
                if _str(approval.get("reason")) else ""
            )
            + "</div>"
        )
    preuves_parts.append(evidence_block(
        "Approbations M3", len(approvals), approval_items,
        "Aucune approbation persistée pour cette mission.",
    ))

    incident_items = []
    for incident in incidents:
        incident_items.append(
            '<div class="au-ev-item">'
            '<div class="au-ev-title">'
            + _audit_badge(_str(incident.get("access_status"), "—"), "bad")
            + " " + _e(_str(incident.get("incident_type"), "incident"))
            + "</div>"
            + '<div class="au-ev-meta">accédé <span class="au-mono">'
            + _e(_str(incident.get("accessed_resource"), "—"))
            + '</span> · demandé <span class="au-mono">'
            + _e(_str(incident.get("requested_resource"), "—"))
            + '</span> · attribution <span class="au-mono">'
            + _e(_str(incident.get("attribution_status"), "—"))
            + "</span> · hop "
            + _e(_str(incident.get("hop_index"), "—"))
            + "</div>"
            + '<div class="au-ev-meta">event_id <span class="au-mono">'
            + _e(incident.get("event_id"))
            + '</span> · trace <span class="au-mono">'
            + _e(incident.get("trace_id"))
            + '</span> · span <span class="au-mono">'
            + _e(incident.get("span_id"))
            + "</span></div></div>"
        )
    preuves_parts.append(evidence_block(
        "Incidents", len(incidents), incident_items,
        "Aucun incident persisté pour cette mission.",
    ))

    preuves_total = (
        len(spans) + len(decisions) + len(detections) + len(cloudtrail)
        + len(correlations) + len(approvals) + len(incidents)
    )
    preuves_card = _audit_card(
        "05", "PREUVES", "".join(preuves_parts),
        _audit_badge(f"{preuves_total} élément(s)", "info"),
    )

    sections = "".join([
        chain_card, timeline_card, anomalies_card, agent_card, preuves_card,
    ])
    return (
        '<div id="journal-audit" class="au-panel">'
        f"{header}{decision_html}"
        f'<div class="au-sections">{sections}</div>'
        "</div>"
    )
