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


def metric(label, value, note=""):
    st.markdown(
        f"""
        <div class="metric">
            <div class="metric-label">{escape(label)}</div>
            <div class="metric-value">{escape(str(value))}</div>
            <div class="metric-note">{escape(note)}</div>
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
forensic = as_dict(forensic_raw)
spans = safe_list(forensic, "spans")
detections = safe_list(forensic, "detections")
decisions = safe_list(forensic, "decisions")

cols = st.columns(6)
values = [
    ("SOC EVENTS", stats.get("total", 0), "Latest 200 persisted events"),
    ("DETECTED", outcomes.get("detected", 0), "Detection outcome"),
    ("BLOCKED", outcomes.get("blocked", 0), "Blocked events"),
    ("ALLOWED", outcomes.get("allowed", 0), "Allowed events"),
    ("DETECTIONS", len(detections), "Selected mission"),
    (
        "DECISIONS",
        len(decisions),
        f"{len(spans)} span(s) · selected mission",
    ),
]

for col, (label, value, note) in zip(cols, values):
    with col:
        metric(label, value, note)


# ============================================================
# ATTACK STORY + PANORAMA — LIVE ATTACK SCENE
# ============================================================

components.html(
    build_panorama_html(
        mission_id=selected_mission,
        forensic=forensic if forensic else None,
        alerts=safe_list(alerts_data, "alerts"),
        approvals=safe_list(approvals_data, "approvals"),
        rule_catalog=safe_list(rules_data, "rules"),
    ),
    height=1520,
    scrolling=False,
)
