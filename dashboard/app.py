import hashlib
import json
import os
import sys
from datetime import datetime
from html import escape
from pathlib import Path

import requests
import streamlit as st
import streamlit.components.v1 as components

_DASHBOARD_DIR = Path(__file__).resolve().parent
if str(_DASHBOARD_DIR) not in sys.path:
    sys.path.insert(0, str(_DASHBOARD_DIR))

from panorama import build_panorama_html


# ============================================================
# CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="AgentTrace | Live Attack Story",
    page_icon="◈",
    layout="wide",
    initial_sidebar_state="expanded",
)

API_URL = os.getenv("AGENTTRACE_API_URL", "http://localhost:8000").rstrip("/")
MONITORING_TOKEN = os.getenv("AGENTTRACE_MONITORING_TOKEN", "")
REFRESH_SECONDS = max(
    1.0,
    float(os.getenv("AGENTTRACE_DASHBOARD_REFRESH_SECONDS", "2")),
)

HEADERS = {
    "X-AgentTrace-Monitoring-Token": MONITORING_TOKEN
}

BG = "#090b0e"
PANEL = "#101419"
PANEL_ALT = "#151b21"
BORDER = "#29313a"
TEXT = "#e6e9ed"
MUTED = "#84909c"
AMBER = "#e5a542"
GREEN = "#52bd8b"
RED = "#e16b6b"
BLUE = "#6e9ed6"


# ============================================================
# STYLE
# ============================================================

st.markdown(
    f"""
    <style>
    @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600;700&family=Inter:wght@400;500;600;700&display=swap');

    html, body, [class*="css"] {{
        font-family: 'Inter', sans-serif;
    }}

    .stApp {{
        background: {BG};
        color: {TEXT};
    }}

    .block-container {{
        max-width: 1800px;
        padding: 1.2rem 2.2rem 2rem 2.2rem;
    }}

    header, footer {{visibility: hidden;}}

    [data-testid="stSidebar"] {{
        background: #0d1116;
        border-right: 1px solid {BORDER};
    }}

    [data-testid="stSidebar"] * {{
        color: {TEXT};
    }}

    .mono {{
        font-family: 'IBM Plex Mono', monospace;
    }}

    .topline {{
        display:flex;
        justify-content:space-between;
        align-items:center;
        border-bottom:1px solid {BORDER};
        padding: 0 0 15px 0;
        margin-bottom: 12px;
    }}

    .brand {{
        font-family:'IBM Plex Mono', monospace;
        font-size:19px;
        font-weight:700;
        letter-spacing:2px;
        color:{TEXT};
    }}

    .brand span {{ color:{AMBER}; }}

    .eyebrow {{
        font-family:'IBM Plex Mono', monospace;
        color:{AMBER};
        font-size:10px;
        letter-spacing:2px;
        font-weight:600;
    }}

    .subtle {{
        color:{MUTED};
        font-size:11px;
    }}

    .metric {{
        background:{PANEL};
        border:1px solid {BORDER};
        border-radius:6px;
        padding:12px 14px;
        min-height:78px;
    }}

    .metric-label {{
        color:{MUTED};
        font-family:'IBM Plex Mono', monospace;
        font-size:9px;
        letter-spacing:1px;
    }}

    .metric-value {{
        color:{TEXT};
        font-family:'IBM Plex Mono', monospace;
        font-size:23px;
        font-weight:600;
        margin-top:7px;
    }}

    .metric-note {{
        color:{MUTED};
        font-size:10px;
        margin-top:2px;
    }}

    .status {{
        display:inline-block;
        font-family:'IBM Plex Mono', monospace;
        font-size:9px;
        padding:4px 7px;
        border-radius:3px;
        border:1px solid {BORDER};
        color:{MUTED};
    }}

    .status-green {{color:{GREEN}; border-color:#285b45;}}
    .status-red {{color:{RED}; border-color:#663b3b;}}
    .status-amber {{color:{AMBER}; border-color:#725528;}}

    .livebar {{
        display:flex;
        align-items:center;
        gap:10px;
        margin: 0 0 12px 0;
        padding: 7px 12px;
        background: #0d1116;
        border: 1px solid {BORDER};
        border-radius: 6px;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9.5px;
        letter-spacing: .7px;
        color: {GREEN};
    }}

    .live-dot {{
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background: {GREEN};
        box-shadow: 0 0 8px rgba(82,189,139,.8);
        animation: livePulse 1.6s ease-in-out infinite;
        flex: 0 0 auto;
    }}

    @keyframes livePulse {{
        0%, 100% {{ opacity: .45; }}
        50% {{ opacity: 1; }}
    }}

    .live-meta {{
        margin-left: auto;
        color: {MUTED};
        letter-spacing: .3px;
    }}

    .metric.tone-red .metric-value {{ color: {RED}; }}
    .metric.tone-amber .metric-value {{ color: {AMBER}; }}
    .metric.tone-green .metric-value {{ color: {GREEN}; }}
    .metric.tone-blue .metric-value {{ color: {BLUE}; }}

    .mission-card {{
        background: {PANEL};
        border: 1px solid {BORDER};
        border-left: 3px solid {AMBER};
        border-radius: 8px;
        padding: 12px 16px;
        margin: 10px 0 12px 0;
    }}

    .mission-card-head {{
        display: flex;
        align-items: center;
        gap: 10px;
        flex-wrap: wrap;
        margin-bottom: 10px;
    }}

    .mission-card-label {{
        color: {AMBER};
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9.5px;
        letter-spacing: 1.4px;
        font-weight: 700;
    }}

    .mission-card-id {{
        color: {TEXT};
        font-family: 'IBM Plex Mono', monospace;
        font-size: 15px;
        font-weight: 700;
        letter-spacing: .6px;
    }}

    .mission-card-time {{
        margin-left: auto;
        color: {MUTED};
        font-family: 'IBM Plex Mono', monospace;
        font-size: 10px;
    }}

    .mission-meta-grid {{
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
        gap: 8px 14px;
    }}

    .mission-meta-item {{
        border: 1px solid #1e2730;
        border-radius: 5px;
        padding: 7px 9px;
        background: #0d1116;
        min-width: 0;
    }}

    .mission-meta-key {{
        color: {MUTED};
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8px;
        letter-spacing: 1px;
    }}

    .mission-meta-val {{
        color: {TEXT};
        font-family: 'IBM Plex Mono', monospace;
        font-size: 11.5px;
        font-weight: 600;
        margin-top: 4px;
        word-break: break-word;
    }}

    .mission-meta-val.tone-green {{ color: {GREEN}; }}
    .mission-meta-val.tone-amber {{ color: {AMBER}; }}
    .mission-meta-val.tone-red {{ color: {RED}; }}
    .mission-meta-val.tone-blue {{ color: {BLUE}; }}
    .mission-meta-val.tone-idle {{ color: {MUTED}; }}
    </style>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# API CLIENT
# ============================================================

def _request(path, params=None, timeout=8):
    if not MONITORING_TOKEN:
        return None, "Monitoring token non configuré."

    try:
        response = requests.get(
            f"{API_URL}{path}",
            headers=HEADERS,
            params=params,
            timeout=timeout,
        )
        response.raise_for_status()
        return response.json(), None
    except requests.RequestException as exc:
        detail = str(exc)
        if getattr(exc, "response", None) is not None:
            try:
                detail = exc.response.json().get("detail", detail)
            except Exception:
                pass
        return None, detail
    except ValueError:
        return None, "Réponse API JSON invalide."


@st.cache_data(ttl=2, show_spinner=False)
def api_get(path, params=None, timeout=8):
    return _request(path, params=params, timeout=timeout)


def safe_list(data, key):
    if not isinstance(data, dict):
        return []
    value = data.get(key, [])
    return value if isinstance(value, list) else []


def as_dict(value):
    return value if isinstance(value, dict) else {}


def mission_ids_from(data):
    ids = []
    for item in safe_list(data, "missions"):
        if not isinstance(item, dict):
            continue
        mission_id = item.get("mission_id")
        if mission_id and str(mission_id) not in ids:
            ids.append(str(mission_id))
    return ids


def live_signature(
    stats_data,
    missions_data,
    alerts_data,
    approvals_data,
    rules_data,
    forensic_data,
    selected_mission,
):
    payload = {
        "stats": stats_data,
        "missions": missions_data,
        "alerts": alerts_data,
        "approvals": approvals_data,
        "rules": rules_data,
        "forensic": forensic_data,
        "selected": selected_mission,
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()


def metric(label, value, note="", tone=""):
    tone_class = f" tone-{tone}" if tone else ""
    st.markdown(
        f"""
        <div class="metric{tone_class}">
            <div class="metric-label">{escape(label)}</div>
            <div class="metric-value">{escape(str(value))}</div>
            <div class="metric-note">{escape(note)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def format_timestamp(value):
    if not value:
        return "—"
    try:
        parsed = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )
        return parsed.strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return str(value)


def selected_mission_entry(missions, selected_id):
    if not selected_id:
        return {}
    for item in missions:
        if isinstance(item, dict) and str(item.get("mission_id")) == str(selected_id):
            return item
    return {}


def status_tone(status):
    value = str(status or "").upper()
    if value == "TERMINÉE":
        return "green"
    if value == "EN ATTENTE":
        return "amber"
    if value == "EN COURS":
        return "blue"
    return "idle"


def render_mission_card(mission, selected_id):
    if not mission:
        st.markdown(
            """
            <div class="mission-card">
              <div class="mission-card-head">
                <span class="mission-card-label">MISSION SOC</span>
                <span class="mission-card-id">AUCUNE MISSION</span>
              </div>
              <div class="subtle">Aucune mission avec preuve persistée. Lance une attaque pour voir apparaître la supervision SOC.</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        return
    mission_id = mission.get("mission_id") or selected_id or "—"
    scenario = mission.get("scenario_id") or "—"
    profile = mission.get("mode") or "—"
    status = mission.get("status") or "—"
    timestamp = format_timestamp(
        mission.get("latest_activity") or mission.get("first_activity")
    )
    first_timestamp = format_timestamp(mission.get("first_activity"))
    last_outcome = mission.get("last_outcome") or "—"
    last_access = mission.get("last_access") or "—"
    outcome_tone = (
        "tone-red" if last_outcome == "DENY"
        else "tone-green" if last_outcome == "ALLOW"
        else "tone-amber" if last_outcome == "REQUIRE_APPROVAL"
        else ""
    )
    access_tone = (
        "tone-amber" if last_access == "FAILURE"
        else "tone-green" if last_access == "SUCCESS"
        else ""
    )
    evidence_summary = (
        f"{mission.get('spans', 0)} spans · {mission.get('decisions', 0)} décisions · "
        f"{mission.get('detections', 0)} détections · {mission.get('cloudtrail_events', 0)} CloudTrail"
    )
    items = [
        ("SCÉNARIO", scenario, "", ""),
        ("PROFIL DE SÉCURITÉ", profile, "", "tone-amber"),
        ("STATUT D'EXÉCUTION", status, "", f"tone-{status_tone(status)}"),
        ("DERNIER VERDICT M5", last_outcome, "", outcome_tone),
        ("DERNIER ACCÈS", last_access, "", access_tone),
        ("PREUVES PERSISTÉES", evidence_summary, "", ""),
    ]
    metas = "".join(
        f'<div class="mission-meta-item">'
        f'<div class="mission-meta-key">{escape(label)}</div>'
        f'<div class="mission-meta-val {extra}">{escape(str(value))}</div>'
        f'</div>'
        for label, value, _, extra in items
    )
    st.markdown(
        f"""
        <div class="mission-card">
          <div class="mission-card-head">
            <span class="mission-card-label">MISSION SOC</span>
            <span class="mission-card-id">{escape(str(mission_id))}</span>
            <span class="mission-card-time">DÉBUT {escape(first_timestamp)} · DERNIÈRE ACTIVITÉ {escape(timestamp)}</span>
          </div>
          <div class="mission-meta-grid">{metas}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


# ============================================================
# DATA LOADING
# ============================================================

stats_data, stats_error = api_get("/monitoring/stats")
missions_data, missions_error = api_get("/monitoring/missions")
alerts_data, alerts_error = api_get(
    "/monitoring/alerts",
    params={"limit": 200, "offset": 0},
)
rules_data, rules_error = api_get("/monitoring/rules")
approvals_data, approvals_error = api_get("/monitoring/approvals")

mission_ids = mission_ids_from(missions_data)


# ============================================================
# HEADER
# ============================================================

st.markdown(
    """
    <div class="topline">
      <div>
        <div class="brand">AGENT<span>TRACE</span></div>
        <div class="eyebrow">LIVE ATTACK STORY / SOC &amp; FORENSICS</div>
      </div>
      <div style="text-align:right">
        <span class="status status-green">READ-ONLY CONSOLE</span>
        <div class="subtle" style="margin-top:7px">M1 — M6 / RÉCIT D'ATTAQUE JUSTIFIÉ</div>
      </div>
    </div>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# SIDEBAR / MISSION SELECTION
# ============================================================

st.sidebar.markdown("### AGENTTRACE")
st.sidebar.caption("ATTAQUE EN COURS / SOC LIVE")

selected_mission = None
if mission_ids:
    known_missions = set(st.session_state.get("known_missions", []))
    current_selection = st.session_state.get("mission_selector")
    if (
        current_selection not in mission_ids
        or any(mid not in known_missions for mid in mission_ids)
    ):
        st.session_state["mission_selector"] = mission_ids[0]
    st.session_state["known_missions"] = mission_ids
    selected_mission = st.sidebar.selectbox(
        "MISSION",
        options=mission_ids,
        key="mission_selector",
    )
else:
    st.session_state["known_missions"] = []
    st.sidebar.info("Aucune mission avec preuve persistée disponible.")

st.sidebar.divider()
st.sidebar.markdown("**DATA SOURCES**")
st.sidebar.caption(f"Auto-refresh : {REFRESH_SECONDS:g}s")
st.sidebar.caption("Monitoring API · forensic correlation")
st.sidebar.caption("OpenTelemetry · CloudTrail")

for label, ok in [
    ("API CONFIGURATION", bool(MONITORING_TOKEN)),
    ("SOC STATISTICS", stats_data is not None),
    ("DETECTION STREAM", alerts_data is not None),
    ("MISSION REGISTRY", missions_data is not None),
    ("SIGMA RULES", rules_data is not None),
    ("APPROVALS", approvals_data is not None),
]:
    st.sidebar.markdown(f"{'🟢' if ok else '⚪'} {label}")


# ============================================================
# SELECTED MISSION FORENSICS
# ============================================================

forensic_raw = None
forensic_error = None
if selected_mission:
    forensic_raw, forensic_error = api_get(
        f"/monitoring/forensics/{selected_mission}"
    )

st.session_state["live_signature"] = live_signature(
    stats_data,
    missions_data,
    alerts_data,
    approvals_data,
    rules_data,
    forensic_raw,
    selected_mission,
)


# ============================================================
# AUTO REFRESH
# ============================================================

@st.fragment(run_every=REFRESH_SECONDS)
def auto_refresh_status():
    live_stats, _ = _request("/monitoring/stats")
    live_missions, _ = _request("/monitoring/missions")
    live_alerts, _ = _request(
        "/monitoring/alerts", params={"limit": 200, "offset": 0}
    )
    live_rules, _ = _request("/monitoring/rules")
    live_approvals, _ = _request("/monitoring/approvals")

    live_ids = mission_ids_from(live_missions)
    candidate = (
        selected_mission if selected_mission in live_ids
        else (live_ids[0] if live_ids else None)
    )
    live_forensic = None
    if candidate:
        live_forensic, _ = _request(f"/monitoring/forensics/{candidate}")

    signature = live_signature(
        live_stats,
        live_missions,
        live_alerts,
        live_approvals,
        live_rules,
        live_forensic,
        candidate,
    )
    if signature != st.session_state.get("live_signature"):
        st.session_state["live_signature"] = signature
        api_get.clear()
        st.rerun(scope="app")

    checked = datetime.now().strftime("%H:%M:%S")
    mission_label = f" · mission {escape(selected_mission)}" if selected_mission else ""
    st.markdown(
        f"""
        <div class="livebar">
          <span class="live-dot"></span>
          <span>LIVE · RAFRAÎCHISSEMENT AUTOMATIQUE {REFRESH_SECONDS:g}s</span>
          <span class="live-meta">Dernière vérification {checked}{mission_label}</span>
        </div>
        """,
        unsafe_allow_html=True,
    )


auto_refresh_status()


if not MONITORING_TOKEN:
    st.error(
        "AGENTTRACE_MONITORING_TOKEN absent. "
        "Configure le secret dans l'environnement du dashboard."
    )

if stats_error:
    st.warning(f"Monitoring indisponible : {stats_error}")

if alerts_error:
    st.warning(f"Alertes indisponibles : {alerts_error}")

if missions_error:
    st.warning(f"Registre des missions indisponible : {missions_error}")

if rules_error:
    st.warning(f"Catalogue Sigma indisponible : {rules_error}")

if approvals_error:
    st.warning(f"Approbations indisponibles : {approvals_error}")

if forensic_error:
    st.warning(f"Rapport forensique indisponible : {forensic_error}")


# ============================================================
# ATTACK METRICS
# ============================================================

stats = as_dict(stats_data)
outcomes = as_dict(stats.get("outcomes"))
access = as_dict(stats.get("access"))
forensic = as_dict(forensic_raw)
spans = safe_list(forensic, "spans")
detections = safe_list(forensic, "detections")
decisions = safe_list(forensic, "decisions")
alert_items = safe_list(alerts_data, "alerts")
mission_entry = selected_mission_entry(
    safe_list(missions_data, "missions"),
    selected_mission,
)

render_mission_card(mission_entry, selected_mission)

risk_level = stats.get("risk_level") or "AUCUN"
risk_tone = {
    "CRITIQUE": "red",
    "ÉLEVÉ": "red",
    "MOYEN": "amber",
    "FAIBLE": "green",
    "AUCUN": "idle",
}.get(risk_level, "")
soc_events = stats.get("soc_events")
if soc_events is None:
    soc_events = sum(
        int(mission.get("spans") or 0)
        + int(mission.get("decisions") or 0)
        + int(mission.get("detections") or 0)
        + int(mission.get("cloudtrail_events") or 0)
        for mission in safe_list(missions_data, "missions")
        if isinstance(mission, dict)
    )
alerts_total = stats.get("alerts_total")
if alerts_total is None:
    alerts_total = len(alert_items)
blocked = access.get("blocked", outcomes.get("blocked", 0))
allowed = access.get("allowed", outcomes.get("allowed", 0))

cols = st.columns(5)
values = [
    (
        "ÉVÉNEMENTS SOC",
        soc_events,
        "Spans + décisions + détections + CloudTrail",
        "",
    ),
    (
        "ALERTES DÉTECTÉES",
        alerts_total,
        "Détections M4 persistées",
        "amber" if alerts_total else "",
    ),
    (
        "ACCÈS BLOQUÉS",
        blocked,
        "Décisions DENY (M5 préventif)",
        "red" if blocked else "",
    ),
    (
        "ACCÈS AUTORISÉS",
        allowed,
        "Décisions ALLOW (M5)",
        "green" if allowed else "",
    ),
    (
        "NIVEAU DE RISQUE",
        risk_level,
        f"{len(detections)} détection(s) · {len(decisions)} décision(s) · {len(spans)} span(s) sur la mission",
        risk_tone,
    ),
]

for col, (label, value, note, tone) in zip(cols, values):
    with col:
        metric(label, value, note, tone)


# ============================================================
# ATTACK STORY + PANORAMA — LIVE ATTACK SCENE
# ============================================================

components.html(
    build_panorama_html(
        mission_id=selected_mission,
        forensic=forensic if forensic else None,
        alerts=alert_items,
        approvals=safe_list(approvals_data, "approvals"),
        rule_catalog=safe_list(rules_data, "rules"),
        mission=mission_entry or None,
    ),
    height=3100,
    scrolling=False,
)
