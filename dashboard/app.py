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

from insights import (
    COLUMNS_ALL,
    COLUMNS_ESSENTIAL,
    DENSITY_COMPACT,
    DENSITY_COMFORT,
    MISSION_ALL,
    SCORE_ALL,
    SCORE_FAIL,
    SCORE_PASS,
    STATUS_ALL,
    STATUS_FULL,
    STATUS_NONE,
    STATUS_PARTIAL,
    STATUS_ZERO,
    TOOL_ALL,
    TOOL_NONE,
    build_agent_trace_graph,
    build_evaluation_csv,
    build_evaluation_rows,
    build_evaluations_table_html,
    build_key_stats_html,
    build_performance_html,
    build_performance_overview,
    build_trace_graph_html,
    filter_evaluation_rows,
)
from panorama import build_panorama_data
from soc_model import (
    agents_inventory,
    forensic_sections,
    normalize_timeline,
)


# ============================================================
# CONFIGURATION
# ============================================================

TAB_EVALS = "ÉVALUATIONS"
TAB_PERFORMANCE = "PERFORMANCE"
TAB_TRACE = "AGENT TRACE"
TAB_LABELS = [TAB_EVALS, TAB_PERFORMANCE, TAB_TRACE]
TAB_KEY = "dashboard_tabs"

VIEW_TABS = {
    "evaluations": TAB_EVALS,
    "performance": TAB_PERFORMANCE,
    "graph": TAB_TRACE,
    "topology": TAB_TRACE,
    "trace": TAB_TRACE,
}

st.set_page_config(
    page_title="AgentTrace | Évaluations · Performance · Trace",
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
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600;700&family=Inter:wght@400;500;600;700&display=swap');

    html, body, [class*="css"] {
        font-family: 'Inter', sans-serif;
    }

    .stApp {
        background: #090b0e;
        color: #e6e9ed;
    }

    .block-container {
        max-width: 1800px;
        padding: 1.2rem 2.2rem 2rem 2.2rem;
    }

    header, footer {visibility: hidden;}

    [data-testid="stSidebar"] {
        background: #0d1116;
        border-right: 1px solid #29313a;
    }

    [data-testid="stSidebar"] * {
        color: #e6e9ed;
    }

    .topline {
        display:flex;
        justify-content:space-between;
        align-items:center;
        border-bottom:1px solid #29313a;
        padding: 0 0 15px 0;
        margin-bottom: 12px;
    }

    .brand {
        font-family:'IBM Plex Mono', monospace;
        font-size:19px;
        font-weight:700;
        letter-spacing:2px;
        color:#e6e9ed;
    }

    .brand span { color:#e5a542; }

    .eyebrow {
        font-family:'IBM Plex Mono', monospace;
        color:#e5a542;
        font-size:10px;
        letter-spacing:2px;
        font-weight:600;
    }

    .subtle {
        color:#84909c;
        font-size:11px;
    }

    .status {
        display:inline-block;
        font-family:'IBM Plex Mono', monospace;
        font-size:9px;
        padding:4px 7px;
        border-radius:3px;
        border:1px solid #29313a;
        color:#84909c;
    }

    .status-green {color:#52bd8b; border-color:#285b45;}

    .livebar {
        display:flex;
        align-items:center;
        gap:10px;
        margin: 0 0 12px 0;
        padding: 7px 12px;
        background: #0d1116;
        border: 1px solid #29313a;
        border-radius: 6px;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9.5px;
        letter-spacing: .7px;
        color: #52bd8b;
    }

    .live-dot {
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background: #52bd8b;
        box-shadow: 0 0 8px rgba(82,189,139,.8);
        animation: livePulse 1.6s ease-in-out infinite;
        flex: 0 0 auto;
    }

    @keyframes livePulse {
        0%, 100% { opacity: .45; }
        50% { opacity: 1; }
    }

    .live-meta {
        margin-left: auto;
        color: #84909c;
        letter-spacing: .3px;
    }

    .section-title {
        color: #e5a542;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 10px;
        letter-spacing: 1.5px;
        font-weight: 700;
        margin: 14px 0 8px 0;
        text-transform: uppercase;
    }

    .pill {
        display: inline-block;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9px;
        font-weight: 700;
        letter-spacing: .5px;
        padding: 3px 7px;
        border-radius: 3px;
        border: 1px solid #29313a;
        color: #84909c;
        background: #0d1116;
    }

    .pill-red { color: #e16b6b; border-color: #663b3b; background: #1a1113; }
    .pill-green { color: #52bd8b; border-color: #285b45; background: #0f1815; }
    .pill-amber { color: #e5a542; border-color: #725528; background: #1a1610; }
    .pill-blue { color: #6e9ed6; border-color: #2f4a68; background: #0f151d; }
    .pill-idle { color: #84909c; border-color: #29313a; background: #0d1116; }

    .eval-page-head {
        display: flex;
        align-items: flex-end;
        justify-content: space-between;
        gap: 12px;
        flex-wrap: wrap;
        margin: 2px 0 8px 0;
    }
    .eval-page-title {
        color: #e6e9ed;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 22px;
        font-weight: 700;
        letter-spacing: 1.2px;
    }
    .eval-page-sub {
        color: #84909c;
        font-size: 11px;
        margin-top: 4px;
    }
    .eval-page-chip {
        color: #e5a542;
        border: 1px solid #725528;
        background: #1a1610;
        border-radius: 4px;
        padding: 4px 8px;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9px;
        letter-spacing: .8px;
    }

    .ks-grid {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 12px;
        margin: 2px 0 14px 0;
    }
    @media (max-width: 1100px) {
        .ks-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
    .ks-card {
        background: #101419;
        border: 1px solid #29313a;
        border-radius: 10px;
        padding: 14px 16px;
        display: flex;
        align-items: center;
        gap: 13px;
        min-width: 0;
    }
    .ks-icon {
        width: 40px;
        height: 40px;
        border-radius: 9px;
        border: 1px solid #29313a;
        background: #0d1116;
        display: flex;
        align-items: center;
        justify-content: center;
        flex: 0 0 auto;
    }
    .ks-body { min-width: 0; }
    .ks-label {
        color: #9aa5b1;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9px;
        letter-spacing: 1px;
        text-transform: uppercase;
    }
    .ks-value {
        color: #e6e9ed;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 25px;
        font-weight: 700;
        line-height: 1.15;
        margin-top: 4px;
    }
    .ks-note {
        color: #71808e;
        font-size: 9.5px;
        margin-top: 3px;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
    }

    .st-key-eval_filters {
        background: #101419;
        border: 1px solid #29313a;
        border-radius: 10px;
        padding: 14px 16px 12px 16px;
        margin: 0 0 10px 0;
    }
    .st-key-eval_filters [data-testid="stWidgetLabel"] p {
        color: #84909c !important;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8.5px !important;
        letter-spacing: 1px;
        text-transform: uppercase;
    }
    .st-key-eval_filters button {
        background: #151b21;
        border: 1px solid #3a4654;
        color: #e6e9ed;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9px;
        letter-spacing: .8px;
    }
    .st-key-eval_toolbar {
        margin: 2px 0 6px 0;
    }
    .st-key-eval_toolbar [data-testid="stWidgetLabel"] p {
        color: #84909c !important;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8.5px !important;
        letter-spacing: 1px;
        text-transform: uppercase;
    }
    .st-key-eval_toolbar button {
        background: #151b21;
        border: 1px solid #3a4654;
        color: #e6e9ed;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9px;
        letter-spacing: .8px;
    }
    .eval-toolbar-meta {
        color: #84909c;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9px;
        letter-spacing: .6px;
        padding: 10px 0 9px 0;
        white-space: nowrap;
    }

    .ev-table-wrap {
        background: #101419;
        border: 1px solid #29313a;
        border-radius: 10px;
        overflow-x: auto;
        margin-top: 4px;
    }
    .ev-table {
        width: 100%;
        border-collapse: collapse;
        min-width: 1180px;
        font-size: 11px;
    }
    .ev-table thead th {
        color: #84909c;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8.5px;
        font-weight: 600;
        letter-spacing: .9px;
        text-transform: uppercase;
        text-align: left;
        padding: 11px 12px;
        border-bottom: 1px solid #29313a;
        background: #0d1116;
        white-space: nowrap;
    }
    .ev-table tbody tr {
        border-bottom: 1px solid #1e2730;
        transition: background .12s ease;
    }
    .ev-table tbody tr:hover { background: #131a21; }
    .ev-table tbody tr:last-child { border-bottom: none; }
    .ev-table td {
        padding: 12px 12px;
        vertical-align: middle;
        color: #e6e9ed;
    }
    .ev-table-wrap.density-compact td { padding: 8px 12px; }
    .ev-table-wrap.density-comfort td { padding: 14px 12px; }
    .ev-ts, .ev-session {
        color: #95a1ae !important;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9.5px;
        white-space: nowrap;
    }
    .ev-name {
        color: #e6e9ed;
        font-weight: 600;
        font-size: 11.5px;
        white-space: nowrap;
    }
    .ev-sub {
        display: flex;
        align-items: center;
        gap: 6px;
        margin-top: 4px;
    }
    .ev-sub .pill { font-size: 8px; padding: 2px 5px; }
    .ev-kind {
        color: #6f7b88;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8px;
        letter-spacing: .6px;
    }
    .ev-num {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 11px;
        color: #cfd6de;
        text-align: center;
    }
    .ev-score-cell { text-align: center; }
    .ev-score {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        min-width: 26px;
        height: 22px;
        border-radius: 999px;
        border: 1px solid #3a4654;
        background: #0d1116;
        color: #84909c;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 10.5px;
        font-weight: 700;
    }
    .ev-score-green { color: #52bd8b; border-color: #285b45; background: #0f1815; }
    .ev-score-red { color: #e16b6b; border-color: #663b3b; background: #1a1113; }
    .ev-score-idle { color: #84909c; border-color: #29313a; background: #0d1116; }
    .ev-tools { white-space: normal; }
    .ev-chip {
        display: inline-block;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8.5px;
        padding: 3px 7px;
        border-radius: 4px;
        border: 1px solid #29313a;
        background: #0d1116;
        color: #84909c;
        margin: 2px 4px 2px 0;
        white-space: nowrap;
    }
    .ev-chip-green { color: #52bd8b; border-color: #285b45; background: #0f1815; }
    .ev-chip-red { color: #e16b6b; border-color: #663b3b; background: #1a1113; }
    .ev-chip-amber { color: #e5a542; border-color: #725528; background: #1a1610; }
    .ev-chip-blue { color: #6e9ed6; border-color: #2f4a68; background: #0f151d; }
    .ev-muted { color: #71808e; font-size: 10px; font-style: italic; }
    .ev-tool-row {
        display: flex;
        align-items: center;
        gap: 7px;
        white-space: nowrap;
    }
    .ev-progress {
        width: 72px;
        height: 5px;
        border-radius: 999px;
        background: #1c242d;
        overflow: hidden;
        flex: 0 0 auto;
    }
    .ev-progress-fill { height: 100%; border-radius: 999px; }
    .ev-fill-green { background: #52bd8b; }
    .ev-fill-red { background: #e16b6b; }
    .ev-fill-amber { background: #e5a542; }
    .ev-fill-idle { background: #4a5868; }
    .ev-pct {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9.5px;
        color: #9aa5b1;
        min-width: 68px;
    }
    .ev-pct-green { color: #52bd8b; }
    .ev-pct-red { color: #e16b6b; }
    .ev-pct-amber { color: #e5a542; }
    .ev-pct-idle { color: #71808e; }
    .ev-count-badge {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        min-width: 20px;
        height: 19px;
        padding: 0 5px;
        border-radius: 5px;
        background: #26c6da;
        color: #062026;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9px;
        font-weight: 700;
    }
    .ev-tool-detail {
        color: #6f7b88;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8px;
        margin-top: 4px;
        white-space: nowrap;
    }
    .ev-actions {
        white-space: nowrap;
    }
    .ev-action {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        height: 25px;
        padding: 0 9px;
        border-radius: 5px;
        border: 1px solid #3a4654;
        background: #151b21;
        color: #cfd6de !important;
        text-decoration: none !important;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9px;
        letter-spacing: .3px;
        margin-right: 5px;
        vertical-align: middle;
    }
    .ev-action:hover {
        border-color: #5b9df9;
        color: #ffffff !important;
        background: #182230;
    }
    .ev-action-primary {
        border-color: #2f4a68;
        color: #8eb8e8 !important;
        background: #0f151d;
    }
    .ev-action-icon {
        padding: 0 8px;
        font-size: 12px;
    }
    .ev-empty {
        border: 1px dashed #29313a;
        border-radius: 8px;
        background: #0d1116;
        color: #84909c;
        padding: 18px 16px;
        text-align: center;
        font-size: 11.5px;
        margin-top: 4px;
    }
    .ev-table-footer {
        color: #6f7b88;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8.5px;
        letter-spacing: .3px;
        padding: 7px 2px 0 2px;
    }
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


def selected_mission_entry(missions, selected_id):
    if not selected_id:
        return {}
    for item in missions:
        if isinstance(item, dict) and str(item.get("mission_id")) == str(selected_id):
            return item
    return {}


def live_signature(
    missions_data,
    alerts_data,
    approvals_data,
    rules_data,
    forensic_data,
    selected_mission,
):
    payload = {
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


def apply_query_params():
    try:
        params = st.query_params
    except Exception:
        return
    try:
        mission = params.get("mission")
        view = params.get("view")
    except Exception:
        return
    if isinstance(mission, list):
        mission = mission[0] if mission else None
    if isinstance(view, list):
        view = view[0] if view else None
    mission = str(mission or "")
    view = str(view or "").lower()
    if mission and mission in mission_ids:
        st.session_state["mission_selector"] = mission
        st.session_state["query_pinned_mission"] = mission
        if view in VIEW_TABS:
            st.session_state[TAB_KEY] = VIEW_TABS[view]
    elif view in VIEW_TABS:
        st.session_state[TAB_KEY] = VIEW_TABS[view]
    try:
        if mission or view:
            st.query_params.clear()
    except Exception:
        pass


# ============================================================
# DATA LOADING
# ============================================================

missions_data, missions_error = api_get("/monitoring/missions")
alerts_data, alerts_error = api_get(
    "/monitoring/alerts",
    params={"limit": 200, "offset": 0},
)
rules_data, rules_error = api_get("/monitoring/rules")
approvals_data, approvals_error = api_get("/monitoring/approvals")

mission_ids = mission_ids_from(missions_data)
apply_query_params()


# ============================================================
# HEADER
# ============================================================

st.markdown(
    """
    <div class="topline">
      <div>
        <div class="brand">AGENT<span>TRACE</span></div>
        <div class="eyebrow">ÉVALUATIONS · PERFORMANCE · AGENT TRACE</div>
      </div>
      <div style="text-align:right">
        <span class="status status-green">READ-ONLY CONSOLE</span>
        <div class="subtle" style="margin-top:7px">Missions persistées · preuves réelles · aucune donnée simulée</div>
      </div>
    </div>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# SIDEBAR / MISSION SELECTION (AGENT TRACE)
# ============================================================

st.sidebar.markdown("### AGENTTRACE")
st.sidebar.caption("MISSION ANALYSÉE PAR AGENT TRACE")

selected_mission = None
if mission_ids:
    known_missions = set(st.session_state.get("known_missions", []))
    current_selection = st.session_state.get("mission_selector")
    pinned_mission = st.session_state.pop("query_pinned_mission", None)
    has_new_missions = any(mid not in known_missions for mid in mission_ids)
    if pinned_mission not in mission_ids and (
        current_selection not in mission_ids or has_new_missions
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
    ("MISSION REGISTRY", missions_data is not None),
    ("DETECTION STREAM", alerts_data is not None),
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

if missions_error:
    st.warning(f"Registre des missions indisponible : {missions_error}")

if alerts_error:
    st.warning(f"Alertes indisponibles : {alerts_error}")

if rules_error:
    st.warning(f"Catalogue Sigma indisponible : {rules_error}")

if approvals_error:
    st.warning(f"Approbations indisponibles : {approvals_error}")

if forensic_error:
    st.warning(f"Rapport forensique indisponible : {forensic_error}")


# ============================================================
# SHARED MISSION VIEW MODEL (AGENT TRACE)
# ============================================================

forensic = as_dict(forensic_raw)
mission_entries = safe_list(missions_data, "missions")
mission_entry = selected_mission_entry(mission_entries, selected_mission)

panorama_data = build_panorama_data(
    selected_mission,
    forensic if forensic else None,
    safe_list(alerts_data, "alerts") if selected_mission else [],
    safe_list(approvals_data, "approvals") if selected_mission else [],
    safe_list(rules_data, "rules"),
    mission_entry or None,
)
timeline = normalize_timeline(
    panorama_data,
    forensic=forensic,
    mission_id=selected_mission,
)
agents = agents_inventory(
    panorama_data,
    forensic=forensic,
    mission_id=selected_mission,
)
forensic_view = forensic_sections(
    forensic,
    panorama_data,
    selected_mission,
)
trace_graph = build_agent_trace_graph(
    panorama_data,
    forensic_view=forensic_view,
    agents=agents,
    timeline=timeline,
    mission=mission_entry,
)


# ============================================================
# ÉVALUATIONS — filters, toolbar and evaluation table
# ============================================================

def _reset_eval_filters():
    st.session_state["eval_f_mission"] = MISSION_ALL
    st.session_state["eval_f_name"] = ""
    st.session_state["eval_f_tool"] = TOOL_ALL
    st.session_state["eval_f_score"] = SCORE_ALL
    st.session_state["eval_f_status"] = STATUS_ALL
    st.session_state["eval_f_search"] = ""


def _eval_select(label, options, key, default):
    if st.session_state.get(key) not in options:
        st.session_state[key] = default
    return st.selectbox(label, options=options, key=key)


def render_evaluations_tab(missions_data):
    mission_items = [
        item for item in safe_list(missions_data, "missions")
        if isinstance(item, dict)
    ]
    rows = build_evaluation_rows(mission_items)
    overview = build_performance_overview(mission_items)

    st.markdown(
        f"""
        <div class="eval-page-head">
          <div>
            <div class="eval-page-title">ÉVALUATIONS</div>
            <div class="eval-page-sub">Résultats d'évaluation des missions AgentTrace persistées</div>
          </div>
          <div class="eval-page-chip">FENÊTRE {escape(str(overview.get("windowLabel") or "—"))} · {len(rows)} MISSION(S) PERSISTÉE(S)</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    mission_options = [MISSION_ALL] + [row["missionId"] for row in rows]
    tool_names = sorted({
        item["name"]
        for row in rows
        for item in (row.get("tools") or [])
        if isinstance(item, dict) and item.get("name")
    })
    tool_options = [TOOL_ALL] + tool_names + [TOOL_NONE]
    score_options = [SCORE_ALL, SCORE_PASS, SCORE_FAIL]
    status_options = [
        STATUS_ALL, STATUS_FULL, STATUS_ZERO, STATUS_PARTIAL, STATUS_NONE,
    ]
    if "eval_f_name" not in st.session_state:
        st.session_state["eval_f_name"] = ""
    if "eval_f_search" not in st.session_state:
        st.session_state["eval_f_search"] = ""

    with st.container(key="eval_filters"):
        f_cols = st.columns(
            [1.15, 1.25, 1.15, 1.0, 1.0, 0.72],
            vertical_alignment="bottom",
        )
        with f_cols[0]:
            f_mission = _eval_select(
                "ÉVALUATION ID", mission_options, "eval_f_mission", MISSION_ALL,
            )
        with f_cols[1]:
            f_name = st.text_input(
                "NOM DE L'ÉVALUATION",
                key="eval_f_name",
                placeholder="ex. ATTACK-01, M2-DELEGATION…",
            )
        with f_cols[2]:
            f_tool = _eval_select(
                "OUTIL SUIVI", tool_options, "eval_f_tool", TOOL_ALL,
            )
        with f_cols[3]:
            f_score = _eval_select(
                "PLAGE DE SCORE", score_options, "eval_f_score", SCORE_ALL,
            )
        with f_cols[4]:
            f_status = _eval_select(
                "STATUT OUTIL", status_options, "eval_f_status", STATUS_ALL,
            )
        with f_cols[5]:
            st.button(
                "RÉINITIALISER",
                key="eval_reset",
                on_click=_reset_eval_filters,
                width="stretch",
            )

    with st.container(key="eval_toolbar"):
        t_cols = st.columns(
            [1.0, 1.0, 0.85, 0.85, 1.45],
            vertical_alignment="bottom",
        )
        with t_cols[0]:
            columns_mode = _eval_select(
                "COLONNES",
                [COLUMNS_ALL, COLUMNS_ESSENTIAL],
                "eval_columns",
                COLUMNS_ALL,
            )
        with t_cols[2]:
            density = _eval_select(
                "DENSITÉ",
                [DENSITY_COMPACT, DENSITY_COMFORT],
                "eval_density",
                DENSITY_COMPACT,
            )
        with t_cols[4]:
            search = st.text_input(
                "RECHERCHE",
                key="eval_f_search",
                placeholder="Rechercher mission, scénario, outil…",
                label_visibility="collapsed",
            )
        filtered = filter_evaluation_rows(
            rows,
            mission=f_mission,
            name=f_name,
            tool=f_tool,
            score=f_score,
            tool_status=f_status,
            search=search,
        )
        active_filters = sum(1 for active in [
            f_mission != MISSION_ALL,
            bool(str(f_name or "").strip()),
            f_tool != TOOL_ALL,
            f_score != SCORE_ALL,
            f_status != STATUS_ALL,
            bool(str(search or "").strip()),
        ] if active)
        with t_cols[1]:
            st.markdown(
                f'<div class="eval-toolbar-meta">FILTRES · {active_filters} actif(s) · '
                f'{len(filtered)}/{len(rows)} ligne(s)</div>',
                unsafe_allow_html=True,
            )
        with t_cols[3]:
            st.download_button(
                "EXPORTER CSV",
                data=build_evaluation_csv(filtered).encode("utf-8-sig"),
                file_name="agenttrace_evaluations.csv",
                mime="text/csv",
                key="eval_export",
                width="stretch",
            )

    st.markdown(
        build_evaluations_table_html(
            filtered,
            columns_mode=columns_mode,
            density=density,
            total_rows=len(rows),
        ),
        unsafe_allow_html=True,
    )


# ============================================================
# PERFORMANCE — system overview and key statistics
# ============================================================

def render_performance_tab(missions_data):
    mission_items = [
        item for item in safe_list(missions_data, "missions")
        if isinstance(item, dict)
    ]
    overview = build_performance_overview(mission_items)

    st.markdown(
        f"""
        <div class="eval-page-head">
          <div>
            <div class="eval-page-title">PERFORMANCE</div>
            <div class="eval-page-sub">Vue d'ensemble système et statistiques clés des missions persistées</div>
          </div>
          <div class="eval-page-chip">FENÊTRE {escape(str(overview.get("windowLabel") or "—"))}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        '<div class="section-title">VUE D\'ENSEMBLE SYSTÈME · 30 DERNIERS JOURS</div>',
        unsafe_allow_html=True,
    )
    components.html(
        build_performance_html(overview),
        height=400,
        scrolling=False,
    )

    st.markdown(
        '<div class="section-title">STATISTIQUES CLÉS</div>',
        unsafe_allow_html=True,
    )
    st.markdown(build_key_stats_html(overview), unsafe_allow_html=True)


# ============================================================
# AGENT TRACE — trace graph
# ============================================================

def render_trace_tab(trace_graph, selected_mission):
    if not selected_mission:
        st.info("Aucune mission avec preuve persistée disponible.")
        return
    graph = as_dict(trace_graph)
    scenario = escape(str(graph.get("scenario") or "—"))
    mode = escape(str(graph.get("mode") or "—"))
    mission_id = escape(str(graph.get("missionId") or selected_mission))
    st.markdown(
        f"""
        <div class="eval-page-head">
          <div>
            <div class="eval-page-title">AGENT TRACE</div>
            <div class="eval-page-sub">Qui a agi, quand, et ce qui a été émis vers l'AgentTrace Store</div>
          </div>
          <div class="eval-page-chip">MISSION {mission_id} · {scenario} · {mode}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown(
        '<div class="section-title">AGENT TRACE STORE · QUI A AGI, QUAND, ET CE QUI A ÉTÉ ÉMIS</div>',
        unsafe_allow_html=True,
    )
    components.html(
        build_trace_graph_html(graph),
        height=620,
        scrolling=False,
    )


# ============================================================
# MAIN TABS
# ============================================================

if TAB_KEY not in st.session_state:
    st.session_state[TAB_KEY] = TAB_EVALS

tabs = st.tabs(
    TAB_LABELS,
    key=TAB_KEY,
    on_change="rerun",
    default=TAB_EVALS,
)

with tabs[0]:
    render_evaluations_tab(missions_data)

with tabs[1]:
    render_performance_tab(missions_data)

with tabs[2]:
    render_trace_tab(trace_graph, selected_mission)
