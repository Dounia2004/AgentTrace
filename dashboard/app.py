import json
import os
from datetime import datetime, timezone
from html import escape

import networkx as nx
import requests
import streamlit as st


# ============================================================
# CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="AgentTrace | Operations Console",
    page_icon="◈",
    layout="wide",
    initial_sidebar_state="expanded",
)

API_URL = os.getenv("AGENTTRACE_API_URL", "http://localhost:8000").rstrip("/")
MONITORING_TOKEN = os.getenv("AGENTTRACE_MONITORING_TOKEN", "")

HEADERS = {
    "X-AgentTrace-Monitoring-Token": MONITORING_TOKEN
}

# Palette inspirée du dashboard de référence.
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
        padding: 1.5rem 2.2rem 3rem 2.2rem;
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
        margin-bottom: 20px;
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

    .panel {{
        background:{PANEL};
        border:1px solid {BORDER};
        border-radius:7px;
        padding:15px 17px;
        margin-bottom:12px;
    }}

    .panel-title {{
        font-family:'IBM Plex Mono', monospace;
        font-size:11px;
        letter-spacing:1.2px;
        color:#cbd2da;
        font-weight:600;
        margin-bottom:13px;
        text-transform:uppercase;
    }}

    .metric {{
        background:{PANEL};
        border:1px solid {BORDER};
        border-radius:6px;
        padding:14px 15px;
        min-height:91px;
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
        font-size:25px;
        font-weight:600;
        margin-top:9px;
    }}

    .metric-note {{
        color:{MUTED};
        font-size:10px;
        margin-top:3px;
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

    .section {{
        font-family:'IBM Plex Mono', monospace;
        font-size:12px;
        font-weight:600;
        letter-spacing:1.3px;
        color:{TEXT};
        margin:23px 0 10px 0;
        padding-bottom:9px;
        border-bottom:1px solid {BORDER};
    }}

    .event {{
        border-bottom:1px solid #222a32;
        padding:9px 0;
        font-family:'IBM Plex Mono', monospace;
        font-size:10px;
    }}

    .event:last-child {{border-bottom:0;}}

    .event-time {{color:{MUTED};}}
    .event-name {{color:#dce2e8;}}
    .event-detail {{color:{MUTED}; margin-top:4px;}}

    .stTabs [data-baseweb="tab-list"] {{
        gap:7px;
        border-bottom:1px solid {BORDER};
    }}

    .stTabs [data-baseweb="tab"] {{
        font-family:'IBM Plex Mono', monospace;
        font-size:10px;
        color:{MUTED};
        background:transparent;
    }}

    .stTabs [aria-selected="true"] {{
        color:{AMBER} !important;
        border-bottom-color:{AMBER} !important;
    }}

    div[data-testid="stDataFrame"] {{
        border:1px solid {BORDER};
        border-radius:6px;
    }}

    .stButton button {{
        border:1px solid {BORDER};
        background:{PANEL_ALT};
        color:{TEXT};
        font-family:'IBM Plex Mono', monospace;
        font-size:10px;
        border-radius:4px;
    }}

    .stButton button:hover {{
        border-color:{AMBER};
        color:{AMBER};
    }}

    div[data-testid="stExpander"] {{
        border:1px solid {BORDER};
        background:{PANEL};
        border-radius:5px;
    }}

    .empty {{
        color:{MUTED};
        font-family:'IBM Plex Mono', monospace;
        font-size:10px;
        padding:14px 0;
    }}
    </style>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# API CLIENT
# ============================================================

@st.cache_data(ttl=8, show_spinner=False)
def api_get(path, params=None, timeout=8):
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


def safe_list(data, key):
    if not isinstance(data, dict):
        return []
    value = data.get(key, [])
    return value if isinstance(value, list) else []


def as_dict(value):
    return value if isinstance(value, dict) else {}


def timestamp_of(item):
    item = as_dict(item)
    value = (
        item.get("timestamp")
        or item.get("start_time")
        or item.get("time")
        or item.get("created_at")
    )
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value / 1_000_000_000, timezone.utc)
        except (ValueError, OSError):
            return None
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def display_time(item):
    dt = timestamp_of(item)
    return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S") if dt else "—"


def short(value, limit=90):
    text = str(value if value is not None else "—")
    return text if len(text) <= limit else text[:limit - 3] + "..."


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


def panel_title(title):
    st.markdown(
        f'<div class="panel-title">{escape(title)}</div>',
        unsafe_allow_html=True,
    )


def dot_escape(value):
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", " ")
    )


def render_event(item, category):
    item = as_dict(item)
    outcome = str(
        item.get("outcome")
        or item.get("event_outcome")
        or item.get("status")
        or category
    ).upper()

    color = (
        GREEN if outcome in ("ALLOW", "ALLOWED", "SUCCESS")
        else RED if outcome in ("DENY", "BLOCKED", "DETECTED", "ERROR")
        else AMBER if outcome == "REQUIRE_APPROVAL"
        else MUTED
    )

    title = (
        item.get("event_type")
        or item.get("action")
        or item.get("name")
        or item.get("tool")
        or category
    )

    detail = (
        item.get("reason")
        or item.get("reason_code")
        or item.get("resource")
        or item.get("description")
        or ""
    )

    mapping_html = ""
    for rule in item.get("sigma_rules") or []:
        rule = as_dict(rule)
        parts = []
        if rule.get("owasp"):
            parts.append(
                "OWASP " + ", ".join(str(value) for value in rule["owasp"])
            )
        if rule.get("atlas"):
            parts.append(
                "ATLAS " + ", ".join(str(value) for value in rule["atlas"])
            )
        if parts:
            mapping_html += (
                f'<div class="event-detail" style="color:{BLUE}">'
                f'{escape(" · ".join(parts))}</div>'
            )

    st.markdown(
        f"""
        <div class="event">
          <div>
            <span class="event-time">{escape(display_time(item))}</span>
            &nbsp; <span style="color:{color}">● {escape(outcome)}</span>
            &nbsp; <span class="event-name">{escape(short(title, 100))}</span>
          </div>
          <div class="event-detail">{escape(short(detail, 180))}</div>
          {mapping_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_incident_card(incident):
    incident = as_dict(incident)
    attribution = str(incident.get("attribution_status") or "UNKNOWN")
    attribution_color = (
        GREEN if attribution == "ATTRIBUTED"
        else AMBER if attribution == "CHAIN_UNVERIFIED"
        else RED
    )
    hop = incident.get("hop_index")
    hop_label = f"HOP {hop}" if hop is not None else "HOP UNRESOLVED"
    verified = incident.get("delegation_chain_verified")
    verified_label = (
        "CHAIN VERIFIED" if verified is True
        else "CHAIN UNVERIFIED" if verified is False
        else "CHAIN NOT EVALUATED"
    )
    chain = incident.get("agent_chain") or []
    chain_label = " → ".join(str(agent) for agent in chain) if chain else "—"

    st.markdown(
        f"""
        <div class="panel">
          <div class="eyebrow">{escape(str(incident.get("incident_type") or "INCIDENT"))}</div>
          <div style="margin:9px 0;font-size:14px">
            <span style="color:{AMBER}">AGENT</span>
            <span class="mono">{escape(str(incident.get("agent_id") or "UNRESOLVED"))}</span>
            &nbsp;·&nbsp; <span style="color:{AMBER}">{escape(hop_label)}</span>
            &nbsp;·&nbsp; <span style="color:{attribution_color}">{escape(attribution)}</span>
          </div>
          <div class="event-detail">PARENT AGENT : {escape(str(incident.get("parent_agent_id") or "—"))}</div>
          <div class="event-detail">AGENT CHAIN : {escape(chain_label)}</div>
          <div class="event-detail">DELEGATION : {escape(verified_label)}</div>
          <div class="event-detail">REQUESTED : {escape(str(incident.get("requested_resource") or "—"))} &nbsp;→&nbsp; ACCESSED : {escape(str(incident.get("accessed_resource") or "—"))}</div>
          <div class="event-detail">ACCESS STATUS : {escape(str(incident.get("access_status") or "—"))}</div>
          <div class="event-detail" style="color:{BLUE}">EVIDENCE · EVENT {escape(str(incident.get("event_id") or "—"))} · TRACE {escape(str(incident.get("trace_id") or "—"))} · SPAN {escape(str(incident.get("span_id") or "—"))}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_text_block(text):
    st.markdown(
        f'<div class="event-detail" style="color:{TEXT};font-size:13px;'
        f'margin-bottom:9px">{escape(str(text or "—"))}</div>',
        unsafe_allow_html=True,
    )


def render_explanation(explanation):
    explanation = as_dict(explanation)
    content = as_dict(explanation.get("explanation"))

    st.markdown(
        '<span class="status status-amber">ADVISORY ONLY · LLM NEVER DECIDES</span>',
        unsafe_allow_html=True,
    )
    st.caption(
        f"Modèle local : {explanation.get('model', '—')} · "
        f"généré le {explanation.get('generated_at', '—')}"
    )

    st.markdown("**Résumé**")
    render_text_block(content.get("summary"))
    st.markdown("**Cause racine**")
    render_text_block(content.get("root_cause"))
    st.markdown("**Impact**")
    render_text_block(content.get("impact"))

    st.markdown("**Actions recommandées**")
    for action in content.get("recommended_actions") or []:
        render_text_block(f"• {action}")

    responsible = safe_list(explanation, "responsible_agents")
    if responsible:
        st.markdown("**Attribution déterministe (hors LLM)**")
        for item in responsible:
            item = as_dict(item)
            st.caption(
                f"{item.get('agent_id') or '—'} · hop {item.get('hop_index')} · "
                f"{item.get('attribution_status') or '—'} · "
                f"event {item.get('event_id') or '—'}"
            )


# ============================================================
# DATA LOADING
# ============================================================

stats, stats_error = api_get("/monitoring/stats")
missions_data, missions_error = api_get("/monitoring/missions")
alerts_data, alerts_error = api_get(
    "/monitoring/alerts",
    params={"limit": 200, "offset": 0},
)
rules_data, rules_error = api_get("/monitoring/rules")
approvals_data, approvals_error = api_get("/monitoring/approvals")

alerts = safe_list(alerts_data, "alerts")
rule_catalog = safe_list(rules_data, "rules")
approval_records = safe_list(approvals_data, "approvals")
mission_records = safe_list(missions_data, "missions")

mission_ids = sorted({
    str(item.get("mission_id"))
    for item in mission_records
    if isinstance(item, dict) and item.get("mission_id")
})

# ============================================================
# HEADER
# ============================================================

st.markdown(
    """
    <div class="topline">
      <div>
        <div class="brand">AGENT<span>TRACE</span></div>
        <div class="eyebrow">SECURITY OBSERVABILITY / OPERATIONS CONSOLE</div>
      </div>
      <div style="text-align:right">
        <span class="status status-green">READ-ONLY CONSOLE</span>
        <div class="subtle" style="margin-top:7px">M1 — M6 / SOC & FORENSICS</div>
      </div>
    </div>
    """,
    unsafe_allow_html=True,
)

if st.button("↻  REFRESH DATA", key="refresh"):
    api_get.clear()
    st.rerun()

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


# ============================================================
# SIDEBAR / MISSION SELECTION
# ============================================================

st.sidebar.markdown("### AGENTTRACE")
st.sidebar.caption("OPERATIONS / INVESTIGATION")

selected_mission = None

if mission_ids:
    selected_mission = st.sidebar.selectbox(
        "MISSION",
        options=mission_ids,
        index=0,
    )
else:
    st.sidebar.info(
        "Aucune mission avec preuve persistée disponible."
    )

st.sidebar.divider()
st.sidebar.markdown("**DATA SOURCES**")
st.sidebar.caption("Monitoring API")
st.sidebar.caption("Persisted SOC evidence")
st.sidebar.caption("Forensic correlation")
st.sidebar.caption("OpenTelemetry / CloudTrail")

for label, ok in [
    ("API CONFIGURATION", bool(MONITORING_TOKEN)),
    ("SOC STATISTICS", stats is not None),
    ("DETECTION STREAM", alerts_data is not None),
    ("MISSION REGISTRY", missions_data is not None),
    ("SIGMA RULES", rules_data is not None),
    ("APPROVALS", approvals_data is not None),
]:
    st.sidebar.markdown(
        f"{'🟢' if ok else '⚪'} {label}"
    )


# ============================================================
# SELECTED MISSION FORENSICS
# ============================================================

forensic = None
forensic_error = None

if selected_mission:
    forensic, forensic_error = api_get(
        f"/monitoring/forensics/{selected_mission}"
    )


# ============================================================
# METRICS
# ============================================================

stats = as_dict(stats)
outcomes = as_dict(stats.get("outcomes"))
severities = as_dict(stats.get("severities"))

total_events = stats.get("total", 0)
detected = outcomes.get("detected", 0)
blocked = outcomes.get("blocked", 0)
allowed = outcomes.get("allowed", 0)

forensic = as_dict(forensic)
spans = safe_list(forensic, "spans")
decisions = safe_list(forensic, "decisions")
detections = safe_list(forensic, "detections")
cloudtrail = safe_list(forensic, "cloudtrail_events")
incidents = safe_list(forensic, "incidents")
agent_chains = safe_list(forensic, "agent_chains")

st.markdown('<div class="section">SYSTEM OVERVIEW</div>', unsafe_allow_html=True)

cols = st.columns(6)
values = [
    ("SOC EVENTS", total_events, "Latest 200 persisted events"),
    ("DETECTED", detected, "Detection outcome"),
    ("BLOCKED", blocked, "Blocked events"),
    ("ALLOWED", allowed, "Allowed events"),
    ("MISSIONS", len(mission_ids), "Persisted evidence registry"),
    ("TRACE SPANS", len(spans), "Selected mission"),
]

for col, (label, value, note) in zip(cols, values):
    with col:
        metric(label, value, note)


# ============================================================
# NAVIGATION
# ============================================================

overview_tab, topology_tab, agent_tab, replay_tab, incident_tab, approvals_tab = st.tabs([
    "OVERVIEW",
    "FLEET / TOPOLOGY",
    "AGENT INSPECTOR",
    "TRACE REPLAY",
    "INCIDENTS",
    "APPROVALS",
])


# ============================================================
# OVERVIEW
# ============================================================

with overview_tab:
    left, right = st.columns([1.2, 1])

    with left:
        with st.container(border=True):
            panel_title("SECURITY DECISIONS")

            if decisions:
                for item in sorted(
                    decisions,
                    key=lambda x: str(as_dict(x).get("timestamp", "")),
                    reverse=True,
                )[:12]:
                    render_event(item, "decision")
            else:
                st.markdown(
                    '<div class="empty">NO DECISION EVIDENCE FOR THIS MISSION</div>',
                    unsafe_allow_html=True,
                )

    with right:
        with st.container(border=True):
            panel_title("DETECTION STREAM")

            if alerts:
                for item in alerts[:12]:
                    render_event(item, "detection")
            else:
                st.markdown(
                    '<div class="empty">NO DETECTION EVENTS AVAILABLE</div>',
                    unsafe_allow_html=True,
                )

    left, right = st.columns([1, 1])

    with left:
        with st.container(border=True):
            panel_title("EVENT OUTCOMES")
            if outcomes:
                st.bar_chart(outcomes)
            else:
                st.markdown(
                    '<div class="empty">NO OUTCOME STATISTICS</div>',
                    unsafe_allow_html=True,
                )

    with right:
        with st.container(border=True):
            panel_title("DETECTION SEVERITY")
            if severities:
                st.bar_chart(severities)
            else:
                st.markdown(
                    '<div class="empty">NO SEVERITY CLASSIFICATION</div>',
                    unsafe_allow_html=True,
                )

    with st.container(border=True):
        panel_title("FLEET / COMPONENT INVENTORY")

        components = [
            ("M1", "Agent Identity Registry"),
            ("M2", "Delegation Chain"),
            ("M3", "Intent Compiler"),
            ("M4", "Abuse Detection"),
            ("M5", "MCP Gateway / Policy Engine"),
            ("M6", "Forensic Audit"),
            ("LAB", "LangGraph / FastMCP"),
        ]

        for code, name in components:
            st.markdown(
                f"""
                <div class="event">
                  <span style="color:{AMBER}">{code}</span>
                  &nbsp; <span class="event-name">{name}</span>
                  <span style="float:right;color:{MUTED}">ARCHITECTURE COMPONENT</span>
                </div>
                """,
                unsafe_allow_html=True,
            )

        st.caption(
            "Inventaire architectural du projet, pas une mesure de disponibilité runtime."
        )


# ============================================================
# FLEET GRAPH / TOPOLOGY
# ============================================================

with topology_tab:

    # ARCHITECTURE PERMANENTE : représentation conceptuelle,
    # indépendante des preuves d'une mission.
    st.markdown("#### AGENTTRACE SYSTEM ARCHITECTURE")
    st.caption(
        "Vue permanente des couches du système. Les liaisons en pointillés "
        "représentent l'architecture logique, pas une exécution constatée."
    )

    architecture_dot = r"""
    digraph AgentTraceArchitecture {
        graph [
            bgcolor="#101419",
            rankdir=TB,
            pad="0.35",
            nodesep="0.35",
            ranksep="0.65",
            fontname="Arial",
            label="AGENTTRACE  |  SECURITY ARCHITECTURE",
            labelloc="t",
            fontcolor="#e6e9ed",
            fontsize=16
        ];
        node [
            shape=box,
            style="rounded,filled",
            fillcolor="#18212a",
            color="#596979",
            fontcolor="#e6e9ed",
            fontname="Arial",
            fontsize=10,
            margin="0.20,0.13"
        ];
        edge [
            color="#84909c",
            fontcolor="#84909c",
            fontname="Arial",
            fontsize=8,
            style=dashed,
            arrowsize=0.7
        ];

        subgraph cluster_identity {
            label="01  INTENTION & IDENTITÉ";
            color="#596979";
            fontcolor="#e5a542";
            style="rounded";
            user [label="USER"];
            compiler [label="M3  |  INTENT COMPILER"];
            registry [label="M1  |  IDENTITY REGISTRY"];
            user -> compiler -> registry;
        }

        subgraph cluster_delegation {
            label="02  AGENT FLEET & DELEGATION";
            color="#596979";
            fontcolor="#e5a542";
            style="rounded";
            main_agent [label="MAIN AGENT"];
            delegation [label="M2  |  DELEGATION REGISTRY"];
            sub_agent [label="SUB-AGENTS"];
            main_agent -> delegation -> sub_agent;
        }

        subgraph cluster_enforcement {
            label="03  SECURITY ENFORCEMENT";
            color="#596979";
            fontcolor="#e5a542";
            style="rounded";
            gateway [label="M5  |  MCP GATEWAY"];
            policies [label="POLICY ENGINE  |  R1 — R7"];
            gateway -> policies;
        }

        subgraph cluster_execution {
            label="04  EXECUTION";
            color="#596979";
            fontcolor="#e5a542";
            style="rounded";
            mcp [label="MCP SERVER"];
            tools [label="TOOLS"];
            resources [label="RESOURCES"];
            mcp -> tools -> resources;
        }

        subgraph cluster_forensics {
            label="05  DETECTION & FORENSICS";
            color="#596979";
            fontcolor="#e5a542";
            style="rounded";
            detection [label="M4  |  ABUSE DETECTION"];
            audit [label="AUDIT / OPENTELEMETRY"];
            forensic [label="M6  |  FORENSIC CORRELATION"];
            detection -> audit -> forensic;
        }

        registry -> main_agent [label="mission identity"];
        sub_agent -> gateway [label="requests"];
        policies -> mcp [label="enforcement"];
        resources -> detection [label="events"];
        audit -> forensic [label="evidence"];
    }
    """
    st.graphviz_chart(architecture_dot, use_container_width=True)

    st.divider()
    st.markdown("#### RUNTIME EVIDENCE — SELECTED MISSION")

    if not selected_mission:
        st.info(
            "Aucune mission sélectionnée. L'architecture ci-dessus reste "
            "visible ; les graphes d'exécution apparaîtront avec des preuves."
        )
    else:
        forensic_data = as_dict(forensic)
        delegation_data = as_dict(forensic_data.get("delegation_graph"))
        delegation_nodes = safe_list(delegation_data, "nodes")
        delegation_edges = safe_list(delegation_data, "edges")

        st.markdown("##### M2 — VERIFIED DELEGATION TOPOLOGY")
        st.caption(
            "Nœuds et arêtes exportés depuis le registre de délégation M2. "
            "Ce graphe est distinct des relations parent/enfant des spans."
        )

        if delegation_nodes:
            delegation_dot = [
                'digraph M2 {',
                'graph [bgcolor="#101419", rankdir=LR, pad="0.3", nodesep="0.5", ranksep="0.8"];',
                'node [shape=box, style="rounded,filled", fillcolor="#18212a", color="#e5a542", fontcolor="#e6e9ed", fontname="Arial", fontsize=10];',
                'edge [color="#e5a542", fontcolor="#e5a542", fontname="Arial", fontsize=8, arrowsize=0.8];',
            ]

            known_node_ids = set()
            for index, node in enumerate(delegation_nodes):
                node = as_dict(node)
                node_id = str(node.get("id") or f"m2-node-{index}")
                known_node_ids.add(node_id)
                label = node.get("name") or node_id
                if node.get("is_root"):
                    label = f"ROOT\\n{label}"
                delegation_dot.append(
                    f'"{dot_escape(node_id)}" [label="{dot_escape(label)}"];'
                )

            rendered_edges = 0
            for edge in delegation_edges:
                edge = as_dict(edge)
                source = str(edge.get("source") or "")
                target = str(edge.get("target") or "")
                if source not in known_node_ids or target not in known_node_ids:
                    continue
                if source == target:
                    continue

                status = "ACTIVE" if edge.get("is_active") else "INACTIVE"
                label = f"M2 {status}"
                delegation_dot.append(
                    f'"{dot_escape(source)}" -> "{dot_escape(target)}" '
                    f'[label="{dot_escape(label)}"];'
                )
                rendered_edges += 1

            delegation_dot.append("}")
            st.graphviz_chart("\n".join(delegation_dot), use_container_width=True)
            st.caption(
                f"{len(delegation_nodes)} M2 nodes · "
                f"{rendered_edges} M2 delegation edges"
            )
        else:
            st.info(
                "Aucune donnée de délégation M2 disponible pour cette mission. "
                "Aucune relation de délégation n'est inventée à partir des spans."
            )

        st.markdown("##### OBSERVED AGENTS & TRACE RELATIONSHIPS")
        st.caption(
            "Les relations ci-dessous sont uniquement des liens parent_span_id "
            "présents dans les traces ; elles ne prouvent pas une délégation M2."
        )

        span_graph = nx.DiGraph()
        span_by_id = {}

        for index, raw_span in enumerate(spans):
            span = as_dict(raw_span)
            span_id = str(span.get("span_id") or f"span-{index}")
            span_by_id[span_id] = span

            attributes = as_dict(span.get("attributes"))
            agent_attributes = as_dict(attributes.get("agent"))
            agent_id = (
                span.get("agent_id")
                or agent_attributes.get("id")
                or span.get("agent")
                or "Agent non identifié"
            )
            span_graph.add_node(
                span_id,
                label=f"{agent_id}\\n{span.get('name') or 'Span'}",
            )

        for span_id, span in span_by_id.items():
            parent_id = span.get("parent_span_id")
            if parent_id and str(parent_id) in span_by_id:
                span_graph.add_edge(str(parent_id), span_id)

        if span_graph.number_of_nodes():
            span_dot = [
                'digraph Spans {',
                'graph [bgcolor="#101419", rankdir=LR, pad="0.3"];',
                'node [shape=box, style="rounded,filled", fillcolor="#18212a", color="#6e9ed6", fontcolor="#e6e9ed", fontname="Arial", fontsize=9];',
                'edge [color="#6e9ed6", arrowsize=0.7];',
            ]

            for node_id, data in span_graph.nodes(data=True):
                label = dot_escape(data.get("label", node_id))
                span_dot.append(f'"{dot_escape(node_id)}" [label="{label}"];')

            for source, target in span_graph.edges():
                span_dot.append(
                    f'"{dot_escape(source)}" -> "{dot_escape(target)}";'
                )

            span_dot.append("}")
            st.graphviz_chart("\n".join(span_dot), use_container_width=True)
            st.caption(
                f"{span_graph.number_of_nodes()} observed spans · "
                f"{span_graph.number_of_edges()} parent-child span links"
            )
        else:
            st.info("Aucun span enregistré pour cette mission.")

    with st.container(border=True):
        panel_title("DELEGATION CHAINS — CORRELATION")

        if agent_chains:
            for index, chain in enumerate(agent_chains, 1):
                with st.expander(f"CHAIN {index}"):
                    st.json(chain)
        else:
            st.markdown(
                '<div class="empty">NO CORRELATED DELEGATION CHAIN EVIDENCE</div>',
                unsafe_allow_html=True,
            )

    with st.container(border=True):
        panel_title("SPAN REGISTRY")

        if spans:
            rows = []
            for span in spans:
                span = as_dict(span)
                attributes = as_dict(span.get("attributes"))
                agent_attributes = as_dict(attributes.get("agent"))
                rows.append({
                    "Agent": (
                        span.get("agent_id")
                        or agent_attributes.get("id")
                        or "Unknown"
                    ),
                    "Operation": span.get("name") or "Unnamed span",
                    "Span ID": span.get("span_id"),
                    "Parent Span": span.get("parent_span_id"),
                    "Status": span.get("status"),
                    "Start": display_time(span),
                })
            st.dataframe(rows, use_container_width=True, hide_index=True)
        else:
            st.caption("No spans.")

# ============================================================
# AGENT INSPECTOR
# ============================================================

with agent_tab:
    st.markdown("#### AGENT / EVIDENCE INSPECTOR")

    if not selected_mission:
        st.info("Sélectionne une mission pour inspecter ses preuves.")
    elif forensic_error:
        st.warning(f"Rapport forensique indisponible : {forensic_error}")
    else:
        st.markdown(f"**Mission :** `{selected_mission}`")

        evidence_groups = [
            ("SPANS", spans),
            ("DECISIONS", decisions),
            ("DETECTIONS", detections),
            ("CLOUDTRAIL EVENTS", cloudtrail),
            ("CORRELATIONS", safe_list(forensic, "correlations")),
            ("VERIFIED AGENT CHAINS", safe_list(forensic, "verified_agent_chains")),
            ("UNVERIFIED AGENT CHAINS", safe_list(forensic, "unverified_agent_chains")),
        ]

        for title, items in evidence_groups:
            with st.expander(f"{title} · {len(items)}", expanded=(title == "DECISIONS")):
                if items:
                    for item in items:
                        st.json(item)
                else:
                    st.caption("No evidence available.")


# ============================================================
# TRACE REPLAY
# ============================================================

with replay_tab:
    st.markdown("#### TRACE RIBBON / CHRONOLOGICAL REPLAY")
    st.caption(
        "Reconstruction chronologique des événements persistés. "
        "Ce mode ne relance pas les agents et ne simule aucune exécution."
    )

    timeline = []

    for category, items in [
        ("SPAN", spans),
        ("DECISION", decisions),
        ("DETECTION", detections),
        ("CLOUDTRAIL", cloudtrail),
    ]:
        for item in items:
            item = as_dict(item)
            dt = timestamp_of(item)
            timeline.append((dt, category, item))

    timeline.sort(
        key=lambda entry: entry[0] or datetime.min.replace(tzinfo=timezone.utc)
    )

    if timeline:
        st.markdown(
            f'<span class="status status-green">{len(timeline)} EVIDENCE EVENTS</span>',
            unsafe_allow_html=True,
        )

        labels = [
            f"{index + 1:03d} · {category} · {short(item.get('event_type') or item.get('name') or item.get('action') or item.get('tool') or category, 45)}"
            for index, (_, category, item) in enumerate(timeline)
        ]

        if len(timeline) > 1:
            position = st.slider(
                "REPLAY POSITION",
                min_value=1,
                max_value=len(timeline),
                value=len(timeline),
                step=1,
            )
        else:
            position = 1
            st.caption("Replay limité à un seul événement.")

        selected = timeline[position - 1]
        dt, category, item = selected

        st.markdown(
            f"""
            <div class="panel">
              <div class="eyebrow">EVENT {position:03d} / {len(timeline):03d}</div>
              <div style="font-family:'IBM Plex Mono';font-size:18px;margin:9px 0">
                {escape(category)}
              </div>
              <div class="subtle">{escape(display_time(item))}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.json(item)

        with st.expander("FULL TRACE TIMELINE"):
            for index, (event_dt, event_category, event) in enumerate(timeline, 1):
                st.markdown(
                    f"**{index:03d} · {event_category}** — {display_time(event)}"
                )
                st.caption(
                    short(
                        event.get("event_type")
                        or event.get("name")
                        or event.get("action")
                        or event.get("reason")
                        or event_category,
                        180,
                    )
                )
    else:
        st.info(
            "Aucun événement chronologique disponible pour cette mission."
        )


# ============================================================
# INCIDENT VIEW
# ============================================================

with incident_tab:
    st.markdown("#### INCIDENT VIEW")
    st.caption(
        "Attribution déterministe : l'agent et le saut responsables sont "
        "calculés par corrélation des traces, décisions et événements CloudTrail."
    )

    if not selected_mission:
        st.info("Sélectionne une mission pour inspecter ses incidents.")
    elif forensic_error:
        st.warning(f"Rapport forensique indisponible : {forensic_error}")
    else:
        verified_chains = safe_list(forensic, "verified_agent_chains")
        unverified_chains = safe_list(forensic, "unverified_agent_chains")

        with st.container(border=True):
            panel_title("ANOMALIES / ATTRIBUTION")

            cols = st.columns(4)
            with cols[0]:
                metric("INCIDENTS", len(incidents), "Scope violations corrélées")
            with cols[1]:
                metric("DETECTIONS", len(detections), "Événements M4 de la mission")
            with cols[2]:
                metric("VERIFIED CHAINS", len(verified_chains), "Chaînes conformes M2")
            with cols[3]:
                metric("UNVERIFIED CHAINS", len(unverified_chains), "Chaînes non prouvées")

            if incidents:
                incident_rows = []
                for incident in incidents:
                    incident = as_dict(incident)
                    incident_rows.append({
                        "Agent": incident.get("agent_id") or "UNRESOLVED",
                        "Hop": incident.get("hop_index"),
                        "Parent": incident.get("parent_agent_id") or "—",
                        "Attribution": incident.get("attribution_status") or "UNKNOWN",
                        "Requested": incident.get("requested_resource") or "—",
                        "Accessed": incident.get("accessed_resource") or "—",
                        "Event": incident.get("event_id") or "—",
                        "Trace": incident.get("trace_id") or "—",
                        "Span": incident.get("span_id") or "—",
                    })
                st.dataframe(
                    incident_rows,
                    use_container_width=True,
                    hide_index=True,
                )
            else:
                st.caption(
                    "Aucun incident corrélé dans les preuves de cette mission."
                )

            if unverified_chains:
                st.warning(
                    f"{len(unverified_chains)} chaîne(s) d'agents observée(s) "
                    "non vérifiée(s) contre le graphe de délégation M2."
                )
                for chain in unverified_chains:
                    label = (
                        " → ".join(str(agent) for agent in chain)
                        if isinstance(chain, list)
                        else str(chain)
                    )
                    st.caption(label)

        if incidents:
            for index, incident in enumerate(incidents, 1):
                incident = as_dict(incident)
                label = (
                    f"INCIDENT {index:03d} · "
                    f"{short(incident.get('incident_type') or 'INCIDENT', 40)} · "
                    f"{short(incident.get('agent_id') or 'UNRESOLVED', 50)}"
                )
                with st.expander(label, expanded=(index == 1)):
                    render_incident_card(incident)
                    st.caption("PREUVES BRUTES")
                    st.json(incident)

    with st.container(border=True):
        panel_title("LLM INCIDENT EXPLANATION (ADVISORY)")
        st.caption(
            "Le LLM local explique les preuves déjà corrélées. "
            "Il ne décide jamais et ne modifie aucune preuve."
        )

        if not selected_mission:
            st.caption("Sélectionne une mission pour demander une explication.")
        elif not (incidents or detections):
            st.caption("Aucun incident ou détection à expliquer pour cette mission.")
        elif st.button(
            "EXPLIQUER L'INCIDENT (LLM LOCAL)",
            key="explain_incident",
        ):
            explanation, explanation_error = api_get(
                f"/monitoring/forensics/{selected_mission}/explanation",
                timeout=90,
            )

            if explanation_error:
                st.warning(f"Explication indisponible : {explanation_error}")
            else:
                render_explanation(explanation)

    with st.container(border=True):
        panel_title("SIGMA DETECTION CATALOG · OWASP / ATLAS MAPPING")

        if rule_catalog:
            for rule in rule_catalog:
                rule = as_dict(rule)
                owasp = ", ".join(
                    str(value) for value in rule.get("owasp") or []
                )
                atlas = ", ".join(
                    str(value) for value in rule.get("atlas") or []
                )
                st.markdown(
                    f"""
                    <div class="event">
                      <span style="color:{AMBER}">{escape(str(rule.get("rule_name") or "rule"))}</span>
                      <span style="float:right;color:{RED}">{escape(str(rule.get("level") or "").upper())}</span>
                      <div class="event-detail">{escape(str(rule.get("title") or ""))} — {escape(str(rule.get("description") or ""))}</div>
                      <div class="event-detail" style="color:{BLUE}">OWASP {escape(owasp or "—")} · MITRE ATLAS {escape(atlas or "—")}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        else:
            st.caption(
                "Catalogue Sigma indisponible (endpoint /monitoring/rules)."
            )

        st.caption(
            "Règles M4 chargées depuis lab/detection/rules, "
            "distinctes des alertes effectivement observées."
        )


# ============================================================
# HUMAN APPROVALS
# ============================================================

with approvals_tab:
    st.markdown("#### HUMAN APPROVAL REQUESTS")
    st.caption(
        "Demandes créées par M3 (intention ambiguë à l'amorçage ou règle R7 "
        "à l'exécution). Le LLM ne décide jamais : la décision est prise par "
        "un humain via l'API d'approbation (jeton humain requis)."
    )

    if approvals_error:
        st.warning(f"Approbations indisponibles : {approvals_error}")

    pending_count = sum(
        1 for item in approval_records
        if as_dict(item).get("status") == "PENDING"
    )
    approved_count = sum(
        1 for item in approval_records
        if as_dict(item).get("status") == "APPROVED"
    )
    rejected_count = sum(
        1 for item in approval_records
        if as_dict(item).get("status") == "REJECTED"
    )

    cols = st.columns(3)
    for col, (label, value, note) in zip(cols, [
        ("PENDING", pending_count, "Awaiting human review"),
        ("APPROVED", approved_count, "Validated by a human"),
        ("REJECTED", rejected_count, "Refused by a human"),
    ]):
        with col:
            metric(label, value, note)

    with st.container(border=True):
        panel_title("APPROVAL REGISTRY (M6 VIEW)")

        if approval_records:
            rows = []
            for raw in sorted(
                approval_records,
                key=lambda item: str(as_dict(item).get("created_at", "")),
                reverse=True,
            ):
                record = as_dict(raw)
                rows.append({
                    "Approval": short(record.get("approval_id"), 18),
                    "Status": record.get("status") or "—",
                    "Mission": record.get("mission_id") or "—",
                    "Agent": record.get("agent_id") or "—",
                    "Tool": record.get("tool") or "—",
                    "Resource": record.get("resource") or "—",
                    "Action": record.get("action") or "—",
                    "Request": short(record.get("user_request"), 70),
                    "Reason": short(record.get("reason"), 70),
                    "Created": display_time(record),
                })
            st.dataframe(rows, use_container_width=True, hide_index=True)
        else:
            st.markdown(
                '<div class="empty">NO HUMAN APPROVAL REQUESTS</div>',
                unsafe_allow_html=True,
            )

    with st.container(border=True):
        panel_title("APPROVAL DETAILS")

        if approval_records:
            for index, raw in enumerate(approval_records, 1):
                record = as_dict(raw)
                status = str(record.get("status") or "—")
                color = (
                    GREEN if status == "APPROVED"
                    else RED if status == "REJECTED"
                    else AMBER
                )
                with st.expander(
                    f"APPROVAL {index:03d} · {status} · "
                    f"{record.get('mission_id') or '—'}"
                ):
                    st.markdown(
                        f'<span class="status" style="color:{color};'
                        f'border-color:{color}">{escape(status)}</span>',
                        unsafe_allow_html=True,
                    )
                    st.caption(
                        f"Approval ID : {record.get('approval_id') or '—'}"
                    )
                    render_text_block(
                        f"Requête : {record.get('user_request') or '—'}"
                    )
                    render_text_block(
                        f"Motif : {record.get('reason') or '—'}"
                    )
                    if (
                        record.get("tool")
                        or record.get("resource")
                        or record.get("action")
                    ):
                        st.caption(
                            f"Contexte : agent {record.get('agent_id') or '—'} · "
                            f"tool {record.get('tool') or '—'} · "
                            f"resource {record.get('resource') or '—'} · "
                            f"action {record.get('action') or '—'}"
                        )
                    if record.get("resolved_at"):
                        st.caption(
                            f"Décision : {status} par "
                            f"{record.get('reviewer_id') or '—'} le "
                            f"{display_time({'timestamp': record.get('resolved_at')})}"
                        )
                    if record.get("resolution_reason"):
                        render_text_block(
                            f"Justification : {record.get('resolution_reason')}"
                        )
        else:
            st.caption("Aucune demande d'approbation.")


# ============================================================
# FOOTER
# ============================================================

st.markdown(
    f"""
    <div style="border-top:1px solid {BORDER};margin-top:30px;padding-top:12px;
                color:{MUTED};font-family:'IBM Plex Mono';font-size:9px">
      AGENTTRACE · READ-ONLY FORENSIC CONSOLE · STREAMLIT / NETWORKX
      <span style="float:right">EVIDENCE-DRIVEN · NO SYNTHETIC EVENTS</span>
    </div>
    """,
    unsafe_allow_html=True,
)
