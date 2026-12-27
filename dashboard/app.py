import hashlib
import json
import os
import sys
from datetime import datetime
from html import escape
from pathlib import Path

import pandas as pd
import requests
import streamlit as st
import streamlit.components.v1 as components

_DASHBOARD_DIR = Path(__file__).resolve().parent
if str(_DASHBOARD_DIR) not in sys.path:
    sys.path.insert(0, str(_DASHBOARD_DIR))

from panorama import build_panorama_data, build_panorama_html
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
from soc_model import (
    LAYERS,
    STATE_LABELS,
    STATE_TONES,
    agents_inventory,
    build_architecture_graph,
    build_three_phase_story,
    event_at_cursor,
    forensic_sections,
    format_ms,
    graph_state_at,
    inspect_edge,
    inspect_node,
    normalize_timeline,
    state_label,
    state_tone,
)


# ============================================================
# CONFIGURATION
# ============================================================

TAB_OVERVIEW = "OVERVIEW"
TAB_EVALS = "ÉVALUATIONS"
TAB_TOPOLOGY = "FLEET TOPOLOGY"
TAB_AGENTS = "AGENT INSPECTOR"
TAB_REPLAY = "TRACE REPLAY"
TAB_FORENSICS = "INCIDENTS / FORENSICS"
TAB_LABELS = [
    TAB_OVERVIEW,
    TAB_EVALS,
    TAB_TOPOLOGY,
    TAB_AGENTS,
    TAB_REPLAY,
    TAB_FORENSICS,
]

st.set_page_config(
    page_title="AgentTrace | SOC Supervision & Forensics",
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

    .section-title {{
        color: {AMBER};
        font-family: 'IBM Plex Mono', monospace;
        font-size: 10px;
        letter-spacing: 1.5px;
        font-weight: 700;
        margin: 14px 0 8px 0;
        text-transform: uppercase;
    }}

    .panel {{
        background: {PANEL};
        border: 1px solid {BORDER};
        border-radius: 6px;
        padding: 12px 14px;
        margin: 0 0 10px 0;
    }}

    .panel .section-title {{
        margin-top: 0;
    }}

    .panel.card-alert {{ border-left: 3px solid {RED}; }}
    .panel.card-decision {{ border-left: 3px solid {BLUE}; }}
    .panel.card-preventive {{ border-left: 3px solid {RED}; }}
    .panel.card-detection {{ border-left: 3px solid {AMBER}; }}
    .panel.card-attribution {{ border-left: 3px solid {AMBER}; }}

    .kv-grid {{
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
        gap: 8px 12px;
    }}

    .kv-item {{
        border: 1px solid #1e2730;
        border-radius: 5px;
        padding: 7px 9px;
        background: #0d1116;
        min-width: 0;
    }}

    .kv-key {{
        color: {MUTED};
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8px;
        letter-spacing: 1px;
        text-transform: uppercase;
    }}

    .kv-val {{
        color: {TEXT};
        font-family: 'IBM Plex Mono', monospace;
        font-size: 11px;
        font-weight: 500;
        margin-top: 4px;
        word-break: break-word;
        line-height: 1.45;
    }}

    .kv-val.tone-red {{ color: {RED}; }}
    .kv-val.tone-green {{ color: {GREEN}; }}
    .kv-val.tone-amber {{ color: {AMBER}; }}
    .kv-val.tone-blue {{ color: {BLUE}; }}

    .pill {{
        display: inline-block;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9px;
        font-weight: 700;
        letter-spacing: .5px;
        padding: 3px 7px;
        border-radius: 3px;
        border: 1px solid {BORDER};
        color: {MUTED};
        background: #0d1116;
    }}

    .pill-red {{ color: {RED}; border-color: #663b3b; background: #1a1113; }}
    .pill-green {{ color: {GREEN}; border-color: #285b45; background: #0f1815; }}
    .pill-amber {{ color: {AMBER}; border-color: #725528; background: #1a1610; }}
    .pill-blue {{ color: {BLUE}; border-color: #2f4a68; background: #0f151d; }}
    .pill-idle {{ color: {MUTED}; border-color: {BORDER}; background: #0d1116; }}

    .chip {{
        display: inline-block;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9.5px;
        padding: 3px 7px;
        border-radius: 3px;
        border: 1px solid {BORDER};
        color: {TEXT};
        background: #0d1116;
        margin: 2px 4px 2px 0;
        white-space: normal;
        word-break: break-word;
    }}

    .chip-red {{ color: {RED}; border-color: #663b3b; }}
    .chip-green {{ color: {GREEN}; border-color: #285b45; }}
    .chip-amber {{ color: {AMBER}; border-color: #725528; }}
    .chip-blue {{ color: {BLUE}; border-color: #2f4a68; }}

    .absence {{
        border: 1px dashed {BORDER};
        border-radius: 6px;
        padding: 10px 12px;
        color: {MUTED};
        font-size: 12px;
        background: #0d1116;
        margin-bottom: 10px;
    }}

    .note {{
        color: {TEXT};
        font-size: 12px;
        line-height: 1.5;
        word-break: break-word;
    }}

    .sigma-rule {{
        border-top: 1px solid #1e2730;
        margin-top: 8px;
        padding-top: 7px;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 10px;
        color: {TEXT};
    }}

    .corr-stage {{
        display: flex;
        flex-wrap: wrap;
        align-items: stretch;
        gap: 6px;
        margin-top: 8px;
    }}

    .corr-box {{
        flex: 1 1 150px;
        border: 1px solid #1e2730;
        border-radius: 5px;
        padding: 7px 9px;
        background: #0d1116;
        min-width: 0;
    }}

    .corr-arrow {{
        align-self: center;
        color: {AMBER};
        font-family: 'IBM Plex Mono', monospace;
        font-size: 13px;
    }}

    .nx-meta {{
        color: {TEXT};
        font-family: 'IBM Plex Mono', monospace;
        font-size: 10px;
        margin-bottom: 9px;
        line-height: 1.6;
    }}

    .nx-grid {{
        display: grid;
        grid-template-columns: repeat(5, minmax(0, 1fr));
        gap: 8px;
    }}

    @media (max-width: 1200px) {{
        .nx-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    }}

    .nx-layer {{
        border: 1px solid #1e2730;
        border-radius: 5px;
        padding: 8px;
        background: #0d1116;
        min-width: 0;
    }}

    .nx-layer-title {{
        color: {AMBER};
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9px;
        letter-spacing: 1px;
        font-weight: 700;
    }}

    .nx-layer-sub {{
        color: {MUTED};
        font-size: 8.5px;
        margin: 3px 0 6px 0;
        line-height: 1.35;
    }}

    .nx-nodes {{
        display: flex;
        flex-direction: column;
        gap: 5px;
    }}

    .nx-node {{
        border: 1px solid {BORDER};
        border-left: 3px solid #4a5561;
        border-radius: 4px;
        padding: 5px 7px;
        background: {PANEL};
    }}

    .nx-node-name {{
        color: {TEXT};
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9.5px;
        font-weight: 600;
        word-break: break-word;
    }}

    .nx-node-state {{
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8.5px;
        margin-top: 2px;
        color: {MUTED};
    }}

    .nx-node-detail {{
        color: {MUTED};
        font-size: 8.5px;
        margin-top: 2px;
        word-break: break-word;
    }}

    .nx-node.nx-idle {{ opacity: .72; border-left-color: #4a5561; }}
    .nx-node.nx-idle .nx-node-state {{ color: {MUTED}; }}
    .nx-node.nx-blue {{ border-left-color: {BLUE}; }}
    .nx-node.nx-blue .nx-node-state {{ color: {BLUE}; }}
    .nx-node.nx-green {{ border-left-color: {GREEN}; }}
    .nx-node.nx-green .nx-node-state {{ color: {GREEN}; }}
    .nx-node.nx-amber {{ border-left-color: {AMBER}; }}
    .nx-node.nx-amber .nx-node-state {{ color: {AMBER}; }}
    .nx-node.nx-red {{ border-left-color: {RED}; }}
    .nx-node.nx-red .nx-node-state {{ color: {RED}; }}

    .nx-edge-title {{
        color: {MUTED};
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8.5px;
        letter-spacing: 1px;
        margin: 10px 0 5px 0;
    }}

    .nx-edges {{
        display: flex;
        flex-wrap: wrap;
        gap: 4px;
    }}

    .nx-edge {{
        display: inline-block;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8.5px;
        padding: 3px 6px;
        border-radius: 3px;
        border: 1px solid {BORDER};
        color: {MUTED};
        background: #0d1116;
    }}

    .nx-edge.nx-edge-idle {{ opacity: .55; }}
    .nx-edge.nx-edge-blue {{ color: {BLUE}; border-color: #2f4a68; }}
    .nx-edge.nx-edge-green {{ color: {GREEN}; border-color: #285b45; }}
    .nx-edge.nx-edge-amber {{ color: {AMBER}; border-color: #725528; }}
    .nx-edge.nx-edge-red {{ color: {RED}; border-color: #663b3b; }}

    .story-hero {{
        background: {PANEL};
        border: 1px solid {BORDER};
        border-left: 3px solid {AMBER};
        border-radius: 8px;
        padding: 13px 16px;
        margin: 8px 0 10px 0;
    }}

    .story-hero.tone-green {{ border-left-color: {GREEN}; }}
    .story-hero.tone-red {{ border-left-color: {RED}; }}
    .story-hero.tone-amber {{ border-left-color: {AMBER}; }}
    .story-hero.tone-blue {{ border-left-color: {BLUE}; }}

    .story-hero-top {{
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 10px;
        flex-wrap: wrap;
        margin-bottom: 8px;
    }}

    .story-hero-title {{
        color: {TEXT};
        font-family: 'IBM Plex Mono', monospace;
        font-size: 13px;
        font-weight: 700;
        letter-spacing: .8px;
    }}

    .story-summary {{
        color: {TEXT};
        font-size: 12.5px;
        line-height: 1.55;
    }}

    .story-line {{
        margin: 4px 0;
    }}

    .story-flow {{
        display: grid;
        grid-template-columns: repeat(5, minmax(0, 1fr));
        gap: 8px;
        margin: 10px 0 12px 0;
    }}

    @media (max-width: 1200px) {{
        .story-flow {{ grid-template-columns: 1fr; }}
    }}

    .story-step {{
        background: {PANEL};
        border: 1px solid {BORDER};
        border-top: 3px solid {MUTED};
        border-radius: 6px;
        padding: 9px 11px;
        min-width: 0;
    }}

    .story-step.tone-blue {{ border-top-color: {BLUE}; }}
    .story-step.tone-green {{ border-top-color: {GREEN}; }}
    .story-step.tone-amber {{ border-top-color: {AMBER}; }}
    .story-step.tone-red {{ border-top-color: {RED}; }}

    .story-step-num {{
        color: {MUTED};
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8.5px;
        letter-spacing: 1.1px;
    }}

    .story-step-label {{
        color: {AMBER};
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9px;
        font-weight: 700;
        letter-spacing: 1.2px;
        margin-top: 3px;
    }}

    .story-step-title {{
        color: {TEXT};
        font-family: 'IBM Plex Mono', monospace;
        font-size: 11px;
        font-weight: 700;
        margin-top: 5px;
        word-break: break-word;
    }}

    .story-step-detail {{
        color: {MUTED};
        font-size: 9.5px;
        line-height: 1.5;
        margin-top: 4px;
        word-break: break-word;
    }}

    .story-disclaimer {{
        border: 1px solid #725528;
        background: #1a1610;
        color: #e5d0aa;
        border-radius: 6px;
        padding: 10px 12px;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9.5px;
        line-height: 1.55;
        margin-top: 8px;
    }}
    </style>
    """,
    unsafe_allow_html=True,
)

st.markdown(
    """
    <style>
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
    if value is None or value == "":
        return "—"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return format_ms(value)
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
# SHARED RENDERING HELPERS
# ============================================================

def esc(value, default="—"):
    if value is None or value == "" or value == [] or value == {}:
        return escape(default)
    return escape(str(value))


def short_text(value, limit=36):
    text = str(value if value is not None else "—")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def panorama_tone(tone):
    return {
        "ok": "green",
        "bad": "red",
        "warn": "amber",
        "info": "blue",
        "green": "green",
        "red": "red",
        "amber": "amber",
        "blue": "blue",
        "idle": "idle",
    }.get(str(tone or ""), "idle")


def outcome_tone(outcome):
    return {
        "ALLOW": "green",
        "DENY": "red",
        "REQUIRE_APPROVAL": "amber",
    }.get(str(outcome or "").upper(), "blue")


def pill(text, tone="idle"):
    safe_tone = tone if tone in ("red", "green", "amber", "blue", "idle") else "idle"
    return (
        f'<span class="pill pill-{safe_tone}">'
        f'{escape(str(text if text is not None and text != "" else "—"))}'
        f'</span>'
    )


def state_pill(state):
    return pill(
        STATE_LABELS.get(state, state_label(state)),
        STATE_TONES.get(state, "idle"),
    )


def chips(values, tone=""):
    items = [str(item) for item in (values or []) if str(item)]
    if not items:
        return '<span class="subtle">—</span>'
    cls = f"chip chip-{tone}" if tone in ("red", "green", "amber", "blue") else "chip"
    return "".join(
        f'<span class="{cls}">{escape(item)}</span>'
        for item in items
    )


def kv_grid(items):
    cells = []
    for label, value_html, extra in items:
        extra_class = f" {extra}" if extra else ""
        cells.append(
            f'<div class="kv-item">'
            f'<div class="kv-key">{escape(str(label))}</div>'
            f'<div class="kv-val{extra_class}">{value_html}</div>'
            f'</div>'
        )
    return f'<div class="kv-grid">{"".join(cells)}</div>'


def panel(title, body_html, extra_class=""):
    title_html = (
        f'<div class="section-title">{escape(str(title))}</div>'
        if title else ""
    )
    return f'<div class="panel {extra_class}">{title_html}{body_html}</div>'


def absence(message):
    return f'<div class="absence">{escape(str(message))}</div>'


def render_absence(message):
    st.markdown(absence(message), unsafe_allow_html=True)


def render_panel(title, body_html, extra_class=""):
    st.markdown(panel(title, body_html, extra_class), unsafe_allow_html=True)


def render_table(rows, key, columns=None, height=None):
    clean_rows = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        clean_rows.append({
            str(k): ("" if v is None else v)
            for k, v in row.items()
        })
    if not clean_rows:
        return False
    frame = pd.DataFrame(clean_rows)
    if columns:
        keep = [column for column in columns if column in frame.columns]
        if keep:
            frame = frame[keep]
    kwargs = {
        "width": "stretch",
        "hide_index": True,
        "key": key,
    }
    if height is not None:
        kwargs["height"] = height
    st.dataframe(frame, **kwargs)
    return True


def fmt_fields(fields):
    parts = []
    for field in fields or []:
        if isinstance(field, (list, tuple)) and len(field) >= 2:
            parts.append(f"{field[0]}={field[1]}")
    return " · ".join(parts)


def rule_rows(rules):
    status_labels = {
        "triggered": "DÉCLENCHÉE",
        "passed": "ÉVALUÉE NON DÉCLENCHÉE",
        "not_evaluated": "NON ÉVALUÉE",
    }
    rows = []
    for rule in rules or []:
        if not isinstance(rule, dict):
            continue
        status = str(rule.get("status") or "not_evaluated")
        rows.append({
            "Règle": str(rule.get("id") or "—"),
            "Titre": str(rule.get("title") or "—"),
            "Objectif": str(rule.get("description") or "—"),
            "Statut": status_labels.get(status, status.upper()),
            "Résultat / détail": str(rule.get("detail") or "—"),
        })
    return rows


def rule_status_tone(status):
    return {
        "triggered": "red",
        "passed": "green",
        "not_evaluated": "idle",
    }.get(str(status or ""), "idle")


def decision_summary_html(decision):
    if not isinstance(decision, dict):
        return absence("Aucune décision M5 persistée.")
    outcome = str(decision.get("outcome") or "—")
    items = [
        ("VERDICT M5", pill(outcome, outcome_tone(outcome)), ""),
        ("RÈGLE DÉCLENCHÉE", esc(decision.get("ruleId")), ""),
        ("SIGNIFICATION", esc(decision.get("meaning")), ""),
        ("JUSTIFICATION", esc(decision.get("reason")), ""),
        ("AGENT", esc(decision.get("agentId")), ""),
        ("HOP", esc(decision.get("hop") if decision.get("hop") is not None else "—"), ""),
        ("OUTIL", esc(decision.get("tool")), ""),
        ("ACTION", esc(decision.get("action")), ""),
        ("RESSOURCE CIBLÉE", esc(decision.get("resource")), ""),
        ("RESSOURCE DEMANDÉE (PORTÉE M3)", esc(decision.get("requestedResource")), ""),
        ("RÈGLES ÉVALUÉES", chips(decision.get("evaluatedRules"), "blue"), ""),
        ("PERMISSIONS DÉTENUES", chips(decision.get("heldPermissions"), "green"), ""),
        ("PERMISSIONS REQUISES", chips(decision.get("requiredPermissions"), "amber"), ""),
        ("PERMISSIONS MANQUANTES", chips(decision.get("missingPermissions"), "red"), ""),
        ("SOURCE DES PERMISSIONS", esc(decision.get("permissionsSource")), ""),
    ]
    if decision.get("eventId") not in (None, ""):
        items.insert(3, ("EVENT ID", esc(decision.get("eventId")), ""))
    if decision.get("timestamp") is not None:
        items.insert(4, ("HORODATAGE", esc(format_ms(decision.get("timestamp"))), ""))
    if decision.get("scopeResources"):
        items.append(("PORTÉE RESSOURCES (M3)", chips(decision.get("scopeResources"), "blue"), ""))
    if decision.get("scopeActions"):
        items.append(("PORTÉE ACTIONS (M3)", chips(decision.get("scopeActions"), "blue"), ""))
    return kv_grid(items)


def evidence_rows(evidence):
    rows = []
    for item in evidence or []:
        if not isinstance(item, dict):
            continue
        rows.append({
            "Horodatage": format_ms(item.get("ts")),
            "Type": str(item.get("kind") or "—"),
            "Titre": str(item.get("title") or "—"),
            "Détail": str(item.get("detail") or "—"),
            "Champs": fmt_fields(item.get("fields")) or "—",
        })
    return rows


# ============================================================
# NETWORKX GRAPH STATE RENDERING
# ============================================================

def render_networkx_state(graph_state, cursor, total_events):
    nodes = graph_state.get("nodes") or {}
    edges = graph_state.get("edges") or {}
    executed_nodes = len(graph_state.get("executedNodes") or [])
    executed_edges = len(graph_state.get("executedEdges") or [])
    future = max(0, int(total_events) - int(cursor))
    meta_parts = [
        f"Événements exécutés : <b>{cursor}</b> / {total_events}",
        f"Événements futurs masqués : <b>{future}</b>",
        f"Nœuds actifs : <b>{executed_nodes}</b> / {len(nodes)}",
        f"Connexions actives : <b>{executed_edges}</b> / {len(edges)}",
    ]
    suspect = graph_state.get("suspectAgent")
    if suspect:
        meta_parts.append(f"Agent mis en cause : <b>{escape(str(suspect))}</b>")
    decision_outcome = graph_state.get("decisionOutcome")
    if decision_outcome:
        meta_parts.append(
            f"Décision M5 : {pill(decision_outcome, outcome_tone(decision_outcome))}"
        )
    layer_cards = []
    for layer in LAYERS:
        node_bits = []
        for node_id in layer["nodes"]:
            info = nodes.get(node_id)
            if not isinstance(info, dict):
                continue
            tone = info.get("tone") if info.get("tone") in (
                "idle", "blue", "green", "amber", "red",
            ) else "idle"
            badge = str(info.get("badge") or "")
            detail = str(info.get("detail") or "")
            state_text = str(info.get("stateLabel") or "INACTIF")
            badge_html = f" · {escape(badge)}" if badge else ""
            detail_html = (
                f'<div class="nx-node-detail">{escape(detail)}</div>'
                if detail else ""
            )
            node_bits.append(
                f'<div class="nx-node nx-{tone}">'
                f'<div class="nx-node-name">{escape(short_text(info.get("label") or node_id, 44))}</div>'
                f'<div class="nx-node-state">{escape(state_text)}{badge_html}</div>'
                f'{detail_html}'
                f'</div>'
            )
        layer_cards.append(
            f'<div class="nx-layer">'
            f'<div class="nx-layer-title">{escape(layer["code"])} · {escape(layer["title"])}</div>'
            f'<div class="nx-layer-sub">{escape(layer["subtitle"])}</div>'
            f'<div class="nx-nodes">{"".join(node_bits)}</div>'
            f'</div>'
        )
    edge_bits = []
    for edge_info in edges.values():
        if not isinstance(edge_info, dict):
            continue
        tone = edge_info.get("tone") if edge_info.get("tone") in (
            "idle", "blue", "green", "amber", "red",
        ) else "idle"
        source_id = edge_info.get("from")
        target_id = edge_info.get("to")
        source_label = short_text(
            (nodes.get(source_id) or {}).get("label") or source_id, 26,
        )
        target_label = short_text(
            (nodes.get(target_id) or {}).get("label") or target_id, 26,
        )
        label = str(edge_info.get("label") or "")
        state_text = str(edge_info.get("stateLabel") or "INACTIF")
        label_html = f" · {escape(label)}" if label else ""
        edge_bits.append(
            f'<span class="nx-edge nx-edge-{tone}">'
            f'{escape(source_label)} → {escape(target_label)}{label_html} · {escape(state_text)}'
            f'</span>'
        )
    body = (
        f'<div class="nx-meta">{" · ".join(meta_parts)}</div>'
        f'<div class="nx-grid">{"".join(layer_cards)}</div>'
        f'<div class="nx-edge-title">CONNEXIONS ORIENTÉES (NETWORKX)</div>'
        f'<div class="nx-edges">{"".join(edge_bits)}</div>'
    )
    return panel(
        f"ÉTAT DU GRAPHE NETWORKX · INSTANT {cursor} / {total_events}",
        body,
    )


# ============================================================
# SPACE 1 — OVERVIEW · SINGLE-STORY ATTACK NARRATIVE
# ============================================================

def open_space(tab):
    st.session_state["soc_tabs"] = tab


def _story_noun(count, singular, plural=None):
    plural = plural or singular + "s"
    return f"{count} {singular if count == 1 else plural}"


def _story_agent_short(value):
    text = str(value or "—")
    return text.removeprefix("agent:")[:8] if text.startswith("agent:") else text


def render_attack_narrative(
    panorama_data,
    forensic_view,
    timeline,
    agents,
    approvals,
    mission_entry,
):
    story = build_three_phase_story(
        panorama_data,
        forensic_view=forensic_view,
        timeline=timeline,
        agents=agents,
        approvals=approvals,
        mission=mission_entry,
    )
    before = story.get("before") or {}
    during = story.get("during") or {}
    after = story.get("after") or {}
    verdict = after.get("verdict") or {}
    comparison = after.get("comparison") or {}

    mission_id = story.get("missionId") or "—"
    scenario = story.get("scenario") or "—"
    mode = story.get("mode") or "—"
    has_mission = bool(mission_id and mission_id != "—")

    request = before.get("userRequest") or {}
    profile = before.get("profile") or {}
    scope = before.get("scope") or {}
    planned_agents = [a for a in (before.get("agents") or []) if isinstance(a, dict)]
    calls = [c for c in (during.get("calls") or []) if isinstance(c, dict)]
    alerts = during.get("alerts") or []
    pending_approvals = during.get("pendingApprovals") or []
    mission_approvals = during.get("approvals") or []
    incident = verdict.get("incident") or {}
    rule = verdict.get("violatedRule")
    responsible = verdict.get("responsible") or {}
    attribution = verdict.get("attribution") or {}
    attack_outcome = verdict.get("attackOutcome") or "INDÉTERMINÉE"
    attack_tone = panorama_tone(verdict.get("attackTone"))
    decision_outcome = verdict.get("decisionOutcome") or "—"

    request_value = request.get("value")
    if request_value:
        request_label = f"« {request_value} »"
        if request.get("persisted"):
            request_source = "demande persistée via l'approbation R7"
        else:
            request_source = (
                f"référence du scénario {scenario} (non persistée dans le journal M5)"
            )
    else:
        request_label = "demande non persistée"
        request_source = "aucune source persistée"

    resources = scope.get("resources") or []
    actions = scope.get("actions") or []
    scope_bits = []
    if resources:
        scope_bits.append("ressource " + ", ".join(str(r) for r in resources))
    if actions:
        scope_bits.append("action " + ", ".join(str(a) for a in actions))
    if scope.get("maxDepth") is not None:
        scope_bits.append(f"profondeur max {scope.get('maxDepth')}")
    scope_text = " · ".join(scope_bits) if scope_bits else "périmètre non persisté"

    agent_chain_text = (
        " → ".join(
            f"{_story_agent_short(a.get('id'))} ({a.get('hopLabel') or '—'})"
            for a in planned_agents
        )
        if planned_agents
        else "aucun agent persisté"
    )
    tool_names = []
    for agent in planned_agents:
        for tool in agent.get("tools") or []:
            if tool not in tool_names:
                tool_names.append(tool)
    for call in calls:
        tool = str(call.get("tool") or "")
        if tool and tool not in tool_names and tool != "delegation.create":
            tool_names.append(tool)

    def call_hop(call):
        label = call.get("hopLabel")
        if label and label != "—":
            return label
        call_short = _story_agent_short(call.get("agentShort") or call.get("agent"))
        for planned in planned_agents:
            if _story_agent_short(planned.get("id")) == call_short:
                return planned.get("hopLabel") or "—"
        return "—"

    def call_sentence(call):
        rule_id = call.get("ruleId")
        rule_title = call.get("ruleTitle")
        rule_part = ""
        if rule_id and rule_id != "—":
            rule_part = f" (règle {rule_id}"
            if rule_title:
                rule_part += f" — {rule_title}"
            rule_part += ")"
        return (
            f"{_story_agent_short(call.get('agentShort') or call.get('agent'))} "
            f"({call_hop(call)}) "
            f"appelle {call.get('tool') or '—'} sur "
            f"{call.get('resource') or '—'} "
            f"→ {call.get('decision') or '—'}{rule_part}"
        )

    summary_lines = []
    profile_label = profile.get("label") or mode
    summary_lines.append(
        f"Contexte : en profil {profile_label}, la demande {request_label} "
        f"({request_source}) fixe le périmètre autorisé : {scope_text}."
    )
    if planned_agents:
        summary_lines.append(f"Chemin des agents : {agent_chain_text}.")
    if calls:
        if len(calls) == 1:
            summary_lines.append(f"Action : {call_sentence(calls[0])}.")
        elif len(calls) <= 3:
            summary_lines.append(
                f"Action : {len(calls)} appels gateway sont tracés — "
                + " ; ".join(call_sentence(c) for c in calls)
                + "."
            )
        else:
            summary_lines.append(
                f"Action : {len(calls)} appels gateway sont tracés, du premier "
                f"({call_sentence(calls[0])}) au dernier ({call_sentence(calls[-1])})."
            )
    else:
        summary_lines.append(
            "Action : aucun appel gateway n'est persisté pour cette mission."
        )
    if alerts:
        summary_lines.append(
            f"Détection : {_story_noun(len(alerts), 'alerte M4')} "
            f"{'déclenchée' if len(alerts) == 1 else 'déclenchées'}."
        )
    if pending_approvals:
        summary_lines.append(
            f"Approbation : {len(pending_approvals)} approbation(s) humaine(s) en attente (R7)."
        )
    elif mission_approvals:
        summary_lines.append(
            f"Approbation : {_story_noun(len(mission_approvals), 'approbation humaine')} tracée(s) (R7)."
        )

    if incident.get("present"):
        raw_incident = incident.get("raw") or {}
        requested = raw_incident.get("requested_resource")
        accessed = raw_incident.get("accessed_resource")
        route = f" ({requested} → {accessed})" if requested or accessed else ""
        summary_lines.append(
            f"Résultat : l'accès hors périmètre aboutit — incident M6 "
            f"{incident.get('type')}{route}."
        )
    elif attack_outcome == "BLOQUÉE":
        summary_lines.append(
            "Résultat : l'accès hors périmètre est bloqué avant exécution ; "
            "aucun incident M6 n'est créé."
        )
    elif attack_outcome == "PARTIELLEMENT BLOQUÉE":
        summary_lines.append(
            "Résultat : une partie des accès est bloquée, mais au moins un accès a abouti."
        )
    elif attack_outcome == "AUTORISÉE":
        summary_lines.append(
            "Résultat : l'accès aboutit dans le périmètre autorisé ; aucun incident M6."
        )
    else:
        summary_lines.append(
            "Résultat : aucun incident M6 n'est persisté ; l'issue reste indéterminée."
        )
    if rule and not (calls and all(c.get("ruleId") == rule.get("id") for c in calls)):
        summary_lines.append(
            f"Règle non respectée : {rule.get('id')} — {rule.get('title')}."
        )
    if responsible.get("present"):
        summary_lines.append(
            f"Attribution : {_story_agent_short(responsible.get('agentId'))} au "
            f"{responsible.get('hopLabel')} est identifié comme responsable "
            f"({responsible.get('basis')})."
        )
    else:
        summary_lines.append(
            "Attribution : aucun agent responsable n'est établi."
        )

    b0 = comparison.get("b0") or {}
    b3 = comparison.get("b3") or {}
    active_mode = comparison.get("activeMode") or mode
    observed_label = comparison.get("observedLabel") or "issue non déterminée"
    summary_lines.append(
        f"Comparaison B0/B3 : B0 (attaque réussie) vs B3 (attaque bloquée). "
        f"Cette mission s'exécute en {active_mode} et observe : {observed_label}. "
        "L'autre profil n'a pas été exécuté dans cette mission."
    )

    headline_map = {
        "RÉUSSIE": "ATTAQUE RÉUSSIE",
        "BLOQUÉE": "ATTAQUE BLOQUÉE",
        "PARTIELLEMENT BLOQUÉE": "ATTAQUE PARTIELLEMENT BLOQUÉE",
        "AUTORISÉE": "ACCÈS AUTORISÉ DANS LE PÉRIMÈTRE",
        "INDÉTERMINÉE": "ISSUE INDÉTERMINÉE",
    }
    headline = headline_map.get(attack_outcome, attack_outcome)

    st.markdown(
        '<div class="section-title">RÉCIT DE L\'ATTAQUE · DE A À Z</div>',
        unsafe_allow_html=True,
    )

    if not has_mission:
        render_absence(
            "Aucune mission sélectionnée : sélectionne une mission dans la barre "
            "latérale pour afficher le récit de l'attaque de A à Z."
        )
    else:
        summary_html = "".join(
            f'<div class="story-line">{esc(line)}</div>' for line in summary_lines
        )
        hero_html = (
            f'<div class="story-hero tone-{attack_tone}">'
            f'<div class="story-hero-top">'
            f'<div class="story-hero-title">{esc(headline)} · {esc(mission_id)}</div>'
            f'<div>{pill(profile_label, "amber")} {pill(scenario, "blue")} {pill(attack_outcome, attack_tone)}</div>'
            f'</div>'
            f'<div class="story-summary">{summary_html}</div>'
            f'</div>'
        )
        st.markdown(hero_html, unsafe_allow_html=True)

        request_title = (
            f"« {request_value} »" if request_value else "Demande non persistée"
        )
        request_detail = f"{profile_label} · {scope_text}"
        if request_value and not request.get("persisted"):
            request_detail += " · référence scénario"

        if planned_agents:
            if len(planned_agents) == 1:
                agents_title = (
                    f"{_story_agent_short(planned_agents[0].get('id'))} · "
                    f"{planned_agents[0].get('hopLabel') or '—'}"
                )
            else:
                agents_title = _story_noun(len(planned_agents), "agent")
            agents_detail = " → ".join(
                f"{_story_agent_short(a.get('id'))} ({a.get('hopLabel') or '—'})"
                for a in planned_agents
            )
            if tool_names:
                agents_detail += " · outils : " + ", ".join(tool_names)
        else:
            agents_title = "Aucun agent persisté"
            agents_detail = "Inventaire M1/M2 indisponible"

        if calls:
            calls_title = _story_noun(len(calls), "appel gateway", "appels gateway")
            shown = calls[:3]
            calls_detail = " · ".join(
                f"{c.get('tool') or '—'} → {c.get('resource') or '—'} "
                f"({_story_agent_short(c.get('agentShort') or c.get('agent'))}, {call_hop(c)})"
                for c in shown
            )
            if len(calls) > len(shown):
                calls_detail += f" · +{len(calls) - len(shown)} autre(s)"
        else:
            calls_title = "Aucun appel gateway"
            calls_detail = "Aucune décision M5 ni événement CloudTrail"

        decision_title = decision_outcome
        call_rule = next(
            (c for c in calls if c.get("ruleId") not in (None, "", "—")),
            None,
        )
        if call_rule:
            decision_detail = f"Règle {call_rule.get('ruleId')}"
            if call_rule.get("ruleTitle"):
                decision_detail += f" · {call_rule.get('ruleTitle')}"
        elif rule and decision_outcome not in ("ALLOW", "—"):
            decision_detail = f"Règle {rule.get('id')} · {rule.get('title')}"
        elif mode == "B0":
            decision_detail = "Profil B0 : aucune règle R1–R7 appliquée"
        else:
            decision_detail = "Aucune règle déclenchée"
        if pending_approvals:
            decision_detail += (
                f" · {len(pending_approvals)} approbation(s) en attente"
            )

        if responsible.get("present"):
            verdict_detail = (
                f"{_story_agent_short(responsible.get('agentId'))} · {responsible.get('hopLabel')} "
                f"responsable ({responsible.get('basis')})"
            )
            if incident.get("present"):
                verdict_detail = f"Incident {incident.get('type')} · " + verdict_detail
            else:
                verdict_detail = "Aucun incident M6 · " + verdict_detail
        elif incident.get("present"):
            verdict_detail = (
                f"Incident {incident.get('type')} · aucun agent attribué"
            )
        elif attack_outcome == "BLOQUÉE":
            verdict_detail = "Accès bloqué avant exécution · aucun incident M6"
        elif attack_outcome == "AUTORISÉE":
            verdict_detail = "Accès dans le périmètre · aucun incident M6"
        else:
            verdict_detail = "Aucun incident M6 · issue indéterminée"

        steps = [
            ("01", "DEMANDE", request_title, request_detail, "blue"),
            ("02", "AGENTS", agents_title, agents_detail, "blue"),
            ("03", "APPELS", calls_title, calls_detail, "amber"),
            (
                "04",
                "DÉCISION M5",
                decision_title,
                decision_detail,
                outcome_tone(decision_outcome),
            ),
            ("05", "VERDICT", headline, verdict_detail, attack_tone),
        ]
        step_html = []
        for num, label, title, detail, tone in steps:
            tone = tone if tone in ("red", "green", "amber", "blue") else "idle"
            step_html.append(
                f'<div class="story-step tone-{tone}">'
                f'<div class="story-step-num">{esc(num)}</div>'
                f'<div class="story-step-label">{esc(label)}</div>'
                f'<div class="story-step-title">{esc(title)}</div>'
                f'<div class="story-step-detail">{esc(detail)}</div>'
                f'</div>'
            )
        st.markdown(
            f'<div class="story-flow">{"".join(step_html)}</div>',
            unsafe_allow_html=True,
        )

    st.markdown(
        '<div class="section-title">SCÈNE PANORAMIQUE · ORDRE RÉEL DES ÉVÉNEMENTS</div>',
        unsafe_allow_html=True,
    )
    st.caption(
        "La demande traverse le compilateur d'intention M3, les agents, la gateway M5, "
        "le moteur de politiques R1–R7, les outils MCP, le stockage simulé, CloudTrail, "
        "la détection M4 et l'attribution M6. Chaque événement est animé à son horodatage persisté."
    )
    components.html(
        build_panorama_html(data=panorama_data),
        height=3100,
        scrolling=False,
    )

    if has_mission:
        context_items = [
            ("MISSION", esc(mission_id), ""),
            ("SCÉNARIO", esc(scenario), ""),
            ("PROFIL D'ÉVALUATION", pill(profile_label, "amber"), ""),
            (
                "DEMANDE UTILISATEUR",
                (
                    f'{pill("PERSISTÉE", "green")} {esc(request_value)}'
                    if request.get("persisted")
                    else (
                        f'{pill("RÉFÉRENCE SCÉNARIO", "amber")} {esc(request_value)}'
                        if request_value
                        else pill("ABSENTE", "idle")
                    )
                ),
                "",
            ),
            ("PÉRIMÈTRE AUTORISÉ", esc(scope_text), ""),
            ("AGENTS", esc(agent_chain_text), ""),
        ]
        decision_items = [
            ("DÉCISION M5", pill(decision_outcome, outcome_tone(decision_outcome)), ""),
            (
                "RÈGLE VIOLÉE / DÉCLENCHÉE",
                (
                    f'{pill(rule.get("id") or "—", "red")} {esc(rule.get("title") or "—")}'
                    if rule
                    else pill("AUCUNE", "green")
                ),
                "",
            ),
            (
                "AGENT RESPONSABLE",
                (
                    f'{pill(responsible.get("hopLabel") or "—", "red")} '
                    f'{esc(_story_agent_short(responsible.get("agentId")))}'
                    if responsible.get("present")
                    else pill("NON ÉTABLI", "idle")
                ),
                "",
            ),
            (
                "BASE D'ATTRIBUTION",
                (
                    f'{pill(attribution.get("status") or "NON ÉTABLIE", panorama_tone(attribution.get("tone")))} '
                    f'{esc(responsible.get("basis") if responsible.get("present") else attribution.get("certainty") or "")}'
                ),
                "",
            ),
            ("ALERTES M4", pill(str(len(alerts)), "amber" if alerts else "idle"), ""),
            (
                "APPROBATIONS R7",
                (
                    pill(f"{len(pending_approvals)} en attente", "amber")
                    if pending_approvals
                    else pill(
                        f"{len(mission_approvals)} tracée(s) · 0 en attente", "idle"
                    )
                ),
                "",
            ),
        ]
        fv = forensic_view if isinstance(forensic_view, dict) else {}
        evidence_counts = {
            "span(s) OTEL": len(fv.get("spans") or []),
            "décision(s) M5": len(fv.get("decisions") or []),
            "détection(s) M4": len(fv.get("detections") or []),
            "événement(s) CloudTrail": len(fv.get("cloudtrail") or []),
        }
        evidence_text = " · ".join(
            f"{value} {key}" for key, value in evidence_counts.items()
        )
        evidence_items = [
            ("PREUVES PERSISTÉES", esc(evidence_text), ""),
            (
                "CHAÎNE D'AGENTS M2",
                f'{pill(verdict.get("chainStatus") or "—", panorama_tone(verdict.get("chainTone")))} '
                f'{verdict.get("verifiedCount") or 0} vérifiée(s) · {verdict.get("unverifiedCount") or 0} non vérifiée(s)',
                "",
            ),
            (
                "B0 · ATTAQUE RÉUSSIE",
                (
                    f'{pill("ACTIF", "amber")} {esc(b0.get("observed") or "—")}'
                    if b0.get("active")
                    else f'{pill("RÉFÉRENCE", "idle")} {esc(b0.get("observed") or "Non exécuté dans cette mission")}'
                ),
                "",
            ),
            (
                "B3 · ATTAQUE BLOQUÉE",
                (
                    f'{pill("ACTIF", "amber")} {esc(b3.get("observed") or "—")}'
                    if b3.get("active")
                    else f'{pill("RÉFÉRENCE", "idle")} {esc(b3.get("observed") or "Non exécuté dans cette mission")}'
                ),
                "",
            ),
            (
                "CHRONOLOGIE",
                esc(
                    f"{len(after.get('timeline') or [])} événement(s) rejouable(s) par mission_id"
                ),
                "",
            ),
        ]
        cols = st.columns(3)
        with cols[0]:
            render_panel(
                "CONTEXTE & PÉRIMÈTRE",
                kv_grid(context_items),
                "card-decision",
            )
        with cols[1]:
            render_panel(
                "DÉCISION & ATTRIBUTION",
                kv_grid(decision_items),
                "card-attribution" if responsible.get("present") else "card-decision",
            )
        with cols[2]:
            render_panel(
                "PREUVES & COMPARAISON B0/B3",
                kv_grid(evidence_items),
                "card-decision",
            )
        st.button(
            "Rejouer la chronologie dans TRACE REPLAY ▶",
            key="narrative_open_replay",
            on_click=open_space,
            args=(TAB_REPLAY,),
        )

    disclaimer = str(after.get("disclaimer") or "")
    if disclaimer:
        st.markdown(
            f'<div class="story-disclaimer">{esc(disclaimer)}</div>',
            unsafe_allow_html=True,
        )


# ============================================================
# SPACE 1 — OVERVIEW
# ============================================================

def render_overview(
    stats_data,
    missions_data,
    alerts_data,
    selected_mission,
    panorama_data,
    forensic_view,
    timeline,
    agents=None,
    approvals=None,
    mission_entry=None,
):
    stats = as_dict(stats_data)
    outcomes = as_dict(stats.get("outcomes"))
    access = as_dict(stats.get("access"))
    mission_items = [
        item for item in safe_list(missions_data, "missions")
        if isinstance(item, dict)
    ]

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
            for mission in mission_items
        )
    alert_items = safe_list(alerts_data, "alerts")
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
            (
                f"{len(forensic_view.get('detections') or [])} détection(s) · "
                f"{len(forensic_view.get('decisions') or [])} décision(s) · "
                f"{len(forensic_view.get('spans') or [])} span(s) sur la mission"
            ),
            risk_tone,
        ),
    ]
    for col, (label, value, note, tone) in zip(cols, values):
        with col:
            metric(label, value, note, tone)

    render_attack_narrative(
        panorama_data,
        forensic_view,
        timeline,
        agents,
        approvals,
        mission_entry,
    )

    # ---------------- General state ----------------
    st.markdown(
        '<div class="section-title">ÉTAT GÉNÉRAL DE LA MISSION SÉLECTIONNÉE</div>',
        unsafe_allow_html=True,
    )
    meta = as_dict(panorama_data.get("mission"))
    if not meta or not meta.get("id"):
        render_absence(
            "Aucune mission sélectionnée : sélectionne une mission dans la barre "
            "latérale pour afficher son état général."
        )
    else:
        state_items = [
            ("MISSION", esc(meta.get("id")), ""),
            ("SCÉNARIO", esc(meta.get("scenario")), ""),
            ("PROFIL DE SÉCURITÉ", pill(meta.get("profile") or "—", "amber"), ""),
            (
                "STATUT D'EXÉCUTION",
                pill(meta.get("status") or "—", panorama_tone(meta.get("statusTone"))),
                "",
            ),
            (
                "NIVEAU DE RISQUE",
                pill(meta.get("risk") or "—", panorama_tone(meta.get("riskTone"))),
                "",
            ),
            (
                "VERDICT DE BOUT EN BOUT",
                pill(meta.get("outcome") or "—", panorama_tone(meta.get("outcomeTone"))),
                "",
            ),
            (
                "CHAÎNE D'AGENTS (M2)",
                pill(meta.get("chain") or "—", panorama_tone(meta.get("chainTone"))),
                "",
            ),
            ("DÉBUT", esc(format_ms(meta.get("firstTimestamp"))), ""),
            ("DERNIÈRE ACTIVITÉ", esc(format_ms(meta.get("timestamp"))), ""),
            ("PREUVES ATTACHÉES (NŒUDS + CONNEXIONS)", esc(panorama_data.get("evidenceCount")), ""),
            ("ÉVÉNEMENTS DE LA TIMELINE", str(len(timeline)), ""),
            (
                "RÉPARTITION DES PREUVES",
                (
                    f"{len(forensic_view.get('spans') or [])} spans · "
                    f"{len(forensic_view.get('decisions') or [])} décisions · "
                    f"{len(forensic_view.get('detections') or [])} détections · "
                    f"{len(forensic_view.get('cloudtrail') or [])} CloudTrail · "
                    f"{len(forensic_view.get('correlations') or [])} corrélations · "
                    f"{len(forensic_view.get('incidents') or [])} incidents"
                ),
                "",
            ),
        ]
        render_panel("MISSION EN COURS D'ANALYSE", kv_grid(state_items))

    # ---------------- Mission registry ----------------
    st.markdown(
        '<div class="section-title">MISSIONS PERSISTÉES (POSTGRESQL · API MONITORING)</div>',
        unsafe_allow_html=True,
    )
    if not mission_items:
        render_absence(
            "Aucune mission persistée n'est disponible. Lance une attaque pour "
            "alimenter le registre et la supervision SOC."
        )
    else:
        registry_rows = []
        for item in mission_items:
            mission_id = str(item.get("mission_id") or "—")
            event_count = sum(
                int(item.get(key) or 0)
                for key in ("spans", "decisions", "detections", "cloudtrail_events")
            )
            registry_rows.append({
                "Sélection": "●" if mission_id == str(selected_mission) else "",
                "Mission": mission_id,
                "Scénario": str(item.get("scenario_id") or "—"),
                "Profil": str(item.get("mode") or "—"),
                "Date d'exécution": format_timestamp(
                    item.get("first_activity") or item.get("latest_activity")
                ),
                "Dernière activité": format_timestamp(item.get("latest_activity")),
                "Événements": event_count,
                "Spans": int(item.get("spans") or 0),
                "Décisions": int(item.get("decisions") or 0),
                "Détections": int(item.get("detections") or 0),
                "CloudTrail": int(item.get("cloudtrail_events") or 0),
                "Statut": str(item.get("status") or "—"),
                "Dernier verdict": str(item.get("last_outcome") or "—"),
                "Dernier accès": str(item.get("last_access") or "—"),
            })
        render_table(
            registry_rows,
            key="overview_missions",
            columns=[
                "Sélection", "Mission", "Scénario", "Profil", "Date d'exécution",
                "Dernière activité", "Événements", "Spans", "Décisions",
                "Détections", "CloudTrail", "Statut", "Dernier verdict",
                "Dernier accès",
            ],
        )
        st.caption(
            f"{len(mission_items)} mission(s) · mission sélectionnée : "
            f"{selected_mission or '—'} (les vues ci-dessous sont filtrées par mission_id)"
        )

    # ---------------- Global alerts summary ----------------
    st.markdown(
        '<div class="section-title">ALERTES SOC M4 · TOUTES MISSIONS</div>',
        unsafe_allow_html=True,
    )
    alert_rows = []
    for item in alert_items:
        if not isinstance(item, dict):
            continue
        rules = item.get("sigma_rules") or []
        names = ", ".join(
            str(
                (rule or {}).get("rule_name")
                or (rule or {}).get("title")
                or "règle"
            )
            for rule in rules
            if isinstance(rule, dict)
        )
        alert_rows.append({
            "Mission": str(item.get("mission_id") or "—"),
            "Alerte": str(item.get("event_type") or item.get("type") or "détection"),
            "Sévérité": str(item.get("severity") or "—").upper(),
            "Horodatage": format_timestamp(item.get("timestamp")),
            "Agent impliqué": str(item.get("agent_id") or "—"),
            "Ressource": str(item.get("resource") or "—"),
            "Outcome": str(item.get("event_outcome") or "—"),
            "Event ID": str(item.get("event_id") or "—"),
            "Règles Sigma": names or "—",
        })
    if not alert_rows:
        render_absence("Aucune alerte M4 persistée (toutes missions).")
    else:
        render_table(alert_rows, key="overview_alerts")
        st.caption(
            f"{len(alert_rows)} alerte(s) M4 · sélectionnée : "
            f"{len(panorama_data.get('alerts') or [])} sur la mission {selected_mission or '—'}"
        )


# ============================================================
# SPACE 2 — FLEET TOPOLOGY
# ============================================================

def focus_agent(agent_id, event_index=None, tab=None):
    st.session_state["shared_agent"] = agent_id
    st.session_state["agent_selector"] = agent_id
    if event_index is not None:
        st.session_state["trace_slider"] = int(event_index)
    if tab:
        st.session_state["soc_tabs"] = tab


def focus_node(node_id):
    st.session_state["topology_node"] = node_id
    st.session_state["soc_tabs"] = TAB_TOPOLOGY


def render_node_details(node_id, panorama_data, forensic, agents):
    info = inspect_node(panorama_data, node_id, forensic=forensic, agents=agents)
    if not info:
        render_absence(f"Nœud {node_id} introuvable dans le graphe de la mission.")
        return
    header_items = [
        ("NŒUD", esc(info.get("label")), ""),
        (
            "COUCHE",
            f'{esc(info.get("layerCode"))} · {esc(info.get("layerTitle"))}',
            "",
        ),
        ("ÉTAT À L'INSTANT COURANT", state_pill(info.get("state")), ""),
        ("BADGE", esc(info.get("badge")), ""),
        ("MISSION", esc(info.get("missionId")), ""),
        ("PREUVES PERSISTÉES", str(info.get("evidenceCount") or 0), ""),
        ("DÉTAIL", esc(info.get("detail") or info.get("idleDetail")), ""),
        (
            "RESPONSABLE / INCIDENT",
            esc(
                info.get("responsibleBadge")
                or ("OUI" if info.get("responsible") else "NON")
            ),
            "tone-red" if info.get("responsible") else "",
        ),
    ]
    render_panel(f"NŒUD NETWORKX · {info.get('label')}", kv_grid(header_items))

    related = info.get("relatedAgents") or []
    if related:
        st.markdown(
            '<div class="section-title">AGENTS ASSOCIÉS À CE NŒUD</div>',
            unsafe_allow_html=True,
        )
        for agent in related:
            col_a, col_b = st.columns([3, 2])
            with col_a:
                st.markdown(
                    f'{pill(agent.get("id") or "—", "blue")} '
                    f'<span class="subtle">{esc(agent.get("role"))}</span>',
                    unsafe_allow_html=True,
                )
            with col_b:
                st.button(
                    f'Ouvrir {agent.get("short") or agent.get("id")} dans Agent Inspector',
                    key=f"topo_open_agent_{node_id}_{agent.get('id')}",
                    on_click=focus_agent,
                    args=(agent.get("id"), None, TAB_AGENTS),
                )

    decision = info.get("decision")
    rules = info.get("rules") or []
    params = info.get("decisionParameters") or {}
    if decision:
        st.markdown(
            '<div class="section-title">DÉCISIONS DE SÉCURITÉ ASSOCIÉES (M5)</div>',
            unsafe_allow_html=True,
        )
        render_panel(
            "DÉCISION M5 ENREGISTRÉE",
            decision_summary_html(decision),
            "card-decision",
        )
    if rules:
        st.markdown(
            '<div class="section-title">MOTEUR DE POLITIQUES · RÈGLES R1–R7</div>',
            unsafe_allow_html=True,
        )
        rule_ids = [str(rule.get("id")) for rule in rules if rule.get("id")]
        if rule_ids:
            if st.session_state.get("topology_rule") not in rule_ids:
                st.session_state["topology_rule"] = rule_ids[0]
            rules_by_id = {str(rule.get("id")): rule for rule in rules}
            selected_rule_id = st.selectbox(
                "SÉLECTIONNER UNE RÈGLE R1–R7",
                options=rule_ids,
                format_func=lambda rid: (
                    f'{rid} · {rules_by_id.get(rid, {}).get("title") or "règle"}'
                ),
                key="topology_rule",
            )
            selected_rule = rules_by_id.get(selected_rule_id, {})
            status = str(selected_rule.get("status") or "not_evaluated")
            rule_items = [
                ("IDENTIFIANT", esc(selected_rule.get("id")), ""),
                ("TITRE", esc(selected_rule.get("title")), ""),
                ("OBJECTIF", esc(selected_rule.get("description")), ""),
                (
                    "STATUT",
                    pill(
                        {
                            "triggered": "DÉCLENCHÉE",
                            "passed": "ÉVALUÉE NON DÉCLENCHÉE",
                            "not_evaluated": "NON ÉVALUÉE",
                        }.get(status, status.upper()),
                        rule_status_tone(status),
                    ),
                    "",
                ),
                ("RÉSULTAT / DÉTAIL", esc(selected_rule.get("detail")), ""),
            ]
            if params:
                param_labels = [
                    ("resource", "PARAMÈTRE · RESSOURCE CIBLÉE"),
                    ("requestedResource", "PARAMÈTRE · RESSOURCE DEMANDÉE"),
                    ("tool", "PARAMÈTRE · OUTIL"),
                    ("action", "PARAMÈTRE · ACTION"),
                    ("agentId", "PARAMÈTRE · AGENT"),
                ]
                for key, label in param_labels:
                    if key in params and params.get(key) not in (None, "", "—"):
                        rule_items.append((label, esc(params.get(key)), ""))
                if params.get("heldPermissions"):
                    rule_items.append(
                        ("PARAMÈTRE · PERMISSIONS DÉTENUES", chips(params.get("heldPermissions"), "green"), "")
                    )
                if params.get("requiredPermissions"):
                    rule_items.append(
                        ("PARAMÈTRE · PERMISSIONS REQUISES", chips(params.get("requiredPermissions"), "amber"), "")
                    )
                if params.get("missingPermissions"):
                    rule_items.append(
                        ("PARAMÈTRE · PERMISSIONS MANQUANTES", chips(params.get("missingPermissions"), "red"), "")
                    )
            if decision:
                rule_items.append((
                    "DÉCISION RÉSULTANTE",
                    (
                        f'{pill(decision.get("outcome") or "—", outcome_tone(decision.get("outcome")))} '
                        f'<span class="subtle">règle {esc(decision.get("ruleId"))} · '
                        f'{esc(decision.get("reason"))}</span>'
                    ),
                    "",
                ))
            render_panel(
                f"RÈGLE {selected_rule_id} · OBJECTIF, PARAMÈTRES ET RÉSULTAT",
                kv_grid(rule_items),
            )
        rows = rule_rows(rules)
        if rows:
            render_table(rows, key=f"node_{node_id}_rules")

    cloudtrail = info.get("cloudtrail") or []
    attempts = info.get("attempts") or []
    if node_id in ("storage", "cloudtrail", "mcp"):
        st.markdown(
            '<div class="section-title">TENTATIVES D\'ACCÈS SUR LA RESSOURCE</div>',
            unsafe_allow_html=True,
        )
        attempt_rows = [{
            "Horodatage": item.get("timestamp"),
            "Event ID": item.get("event_id"),
            "Agent": item.get("agent"),
            "Hop": item.get("hop") if item.get("hop") is not None else "—",
            "Outil": item.get("tool"),
            "Action": item.get("action"),
            "Ressource": item.get("resource"),
            "Verdict": item.get("outcome"),
            "Règle": item.get("rule_id") or "—",
            "Justification": item.get("reason"),
        } for item in attempts if isinstance(item, dict)]
        if attempt_rows:
            render_table(attempt_rows, key=f"node_{node_id}_attempts")
        else:
            render_absence("Aucune tentative d'accès enregistrée pour cette ressource.")
        st.markdown(
            '<div class="section-title">ÉVÉNEMENTS CLOUDTRAIL CORRESPONDANTS</div>',
            unsafe_allow_html=True,
        )
        cloudtrail_rows = [{
            "Horodatage": item.get("timestamp"),
            "Événement": item.get("eventName"),
            "Event ID": item.get("eventId"),
            "Agent": item.get("agent"),
            "Ressource": item.get("resource"),
            "Action": item.get("action"),
            "Résultat": item.get("result"),
            "Trace": item.get("traceId"),
            "Span": item.get("spanId"),
            "Erreur": item.get("error") or "—",
        } for item in cloudtrail if isinstance(item, dict)]
        if cloudtrail_rows:
            render_table(cloudtrail_rows, key=f"node_{node_id}_cloudtrail")
        else:
            render_absence("Aucun événement CloudTrail associé à cette ressource.")

    st.markdown(
        '<div class="section-title">PREUVES PERSISTÉES POUR CE COMPOSANT</div>',
        unsafe_allow_html=True,
    )
    ev_rows = evidence_rows(info.get("evidence") or [])
    if ev_rows:
        render_table(ev_rows, key=f"node_{node_id}_evidence")
    else:
        render_absence("Aucune preuve persistée pour ce composant : il reste inactif (gris).")


def render_edge_details(edge_id, panorama_data, forensic):
    info = inspect_edge(panorama_data, edge_id, forensic=forensic)
    if not info:
        render_absence(f"Connexion {edge_id} introuvable dans le graphe de la mission.")
        return
    header_items = [
        ("CONNEXION", esc(info.get("id")), ""),
        (
            "RELATION ORIENTÉE",
            f'{esc(info.get("fromLabel"))} → {esc(info.get("toLabel"))}',
            "",
        ),
        ("ÉTIQUETTE", esc(info.get("label")), ""),
        ("ÉTAT À L'INSTANT COURANT", state_pill(info.get("state")), ""),
        ("MISSION", esc(info.get("missionId")), ""),
        ("PREUVES PERSISTÉES", str(info.get("evidenceCount") or 0), ""),
    ]
    render_panel(f"CONNEXION NETWORKX · {info.get('from')} → {info.get('to')}", kv_grid(header_items))

    relation_items = [
        ("PERMISSIONS TRANSMISES / ENGAGÉES", chips(info.get("permissions"), "blue"), ""),
        ("TRACES ASSOCIÉES", chips(info.get("traceIds"), "green"), ""),
        ("IDENTIFIANTS D'ÉVÉNEMENTS", chips(info.get("eventIds"), "amber"), ""),
    ]
    render_panel("RELATION, PERMISSIONS ET TRACES", kv_grid(relation_items))

    delegations = info.get("delegations") or []
    if delegations:
        st.markdown(
            '<div class="section-title">INFORMATIONS DE DÉLÉGATION</div>',
            unsafe_allow_html=True,
        )
        rows = [{
            "Source": item.get("source"),
            "Cible": item.get("target"),
            "Delegation ID": item.get("delegationId"),
            "Permissions": ", ".join(item.get("permissions") or []) or "—",
            "Active": "OUI" if item.get("active") else "NON",
        } for item in delegations if isinstance(item, dict)]
        render_table(rows, key=f"edge_{edge_id}_delegations")

    decision = info.get("decision")
    if decision:
        render_panel(
            "DÉCISION DE SÉCURITÉ ASSOCIÉE",
            decision_summary_html(decision),
            "card-decision",
        )

    st.markdown(
        '<div class="section-title">PREUVES PERSISTÉES POUR CETTE CONNEXION</div>',
        unsafe_allow_html=True,
    )
    ev_rows = evidence_rows(info.get("evidence") or [])
    if ev_rows:
        render_table(ev_rows, key=f"edge_{edge_id}_evidence")
    else:
        render_absence(
            "Aucune preuve persistée pour cette connexion : elle reste inactive (grise)."
        )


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


def render_evaluations(missions_data):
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
            <div class="eval-page-sub">Dashboard · Performance Overview &amp; résultats d'évaluation des missions AgentTrace</div>
          </div>
          <div class="eval-page-chip">FENÊTRE {escape(str(overview.get("windowLabel") or "—"))} · {len(rows)} MISSION(S) PERSISTÉE(S)</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        '<div class="section-title">PERFORMANCE OVERVIEW · 30 DERNIERS JOURS</div>',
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

    st.markdown(
        '<div class="section-title">ÉVALUATIONS · FILTRES ET TABLE DES MISSIONS</div>',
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


def render_fleet_topology(
    panorama_data,
    forensic,
    forensic_view,
    agents,
    architecture,
    graph_state,
    current_cursor,
    total_events,
    timeline=None,
    mission_entry=None,
    trace_graph=None,
):
    node_count = architecture.number_of_nodes()
    edge_count = architecture.number_of_edges()
    executed_nodes = len(graph_state.get("executedNodes") or [])
    executed_edges = len(graph_state.get("executedEdges") or [])
    cols = st.columns(5)
    with cols[0]:
        metric(
            "COUCHES ARCHITECTURALES",
            len(LAYERS),
            "Intention → Détection & investigation",
            "",
        )
    with cols[1]:
        metric(
            "NŒUDS NETWORKX",
            node_count,
            f"{executed_nodes} actif(s) · {node_count - executed_nodes} inactif(s)",
            "blue" if executed_nodes else "",
        )
    with cols[2]:
        metric(
            "CONNEXIONS ORIENTÉES",
            edge_count,
            f"{executed_edges} activée(s) · {edge_count - executed_edges} inactive(s)",
            "blue" if executed_edges else "",
        )
    with cols[3]:
        metric(
            "CURSEUR DE REPLAY",
            f"{current_cursor} / {total_events}",
            f"{max(0, total_events - current_cursor)} événement(s) futur(s) masqué(s)",
            "",
        )
    decision_outcome = graph_state.get("decisionOutcome")
    with cols[4]:
        metric(
            "DERNIÈRE DÉCISION M5",
            decision_outcome or "—",
            f"Agent mis en cause : {graph_state.get('suspectAgent') or '—'}",
            outcome_tone(decision_outcome) if decision_outcome else "",
        )

    if total_events == 0:
        st.caption(
            "Aucun événement persisté pour cette mission : tous les composants et "
            "connexions restent gris (inactifs), aucune progression n'est inventée."
        )

    if trace_graph is None:
        trace_graph = build_agent_trace_graph(
            panorama_data,
            forensic_view=forensic_view,
            agents=agents,
            timeline=timeline,
            mission=mission_entry,
        )
    st.markdown(
        '<div class="section-title">AGENT TRACE STORE · QUI A AGI, QUAND, ET CE QUI A ÉTÉ ÉMIS</div>',
        unsafe_allow_html=True,
    )
    components.html(
        build_trace_graph_html(trace_graph),
        height=620,
        scrolling=False,
    )

    st.markdown(render_networkx_state(graph_state, current_cursor, total_events), unsafe_allow_html=True)

    st.markdown(
        '<div class="section-title">VISUALISATION ARCHITECTURALE INTERACTIVE · 5 COUCHES '
        '(CLIQUER SUR UN NŒUD, UNE CONNEXION, UNE ÉTAPE OU UN ÉVÉNEMENT)</div>',
        unsafe_allow_html=True,
    )
    components.html(
        build_panorama_html(data=panorama_data),
        height=3100,
        scrolling=False,
    )

    st.markdown(
        '<div class="section-title">INSPECTEUR NETWORKX · NŒUDS ET CONNEXIONS</div>',
        unsafe_allow_html=True,
    )
    node_ids = list(architecture.nodes)
    edge_ids = [
        str(architecture.edges[source, target].get("id") or f"{source}_{target}")
        for source, target in architecture.edges
    ]
    node_labels = {
        node_id: (
            f'{architecture.nodes[node_id].get("layer_code", "")} · '
            f'{architecture.nodes[node_id].get("label", node_id)}'
        )
        for node_id in node_ids
    }
    edge_labels = {
        str(architecture.edges[source, target].get("id") or f"{source}_{target}"): (
            f'{source} → {target}'
            f' · {architecture.edges[source, target].get("label") or ""}'.strip()
        )
        for source, target in architecture.edges
    }
    if not node_ids:
        render_absence("Aucun nœud d'architecture disponible pour cette mission.")
        return
    if st.session_state.get("topology_node") not in node_ids:
        st.session_state["topology_node"] = node_ids[0]
    if edge_ids and st.session_state.get("topology_edge") not in edge_ids:
        st.session_state["topology_edge"] = edge_ids[0]

    col_node, col_edge = st.columns(2)
    with col_node:
        node_id = st.selectbox(
            "NŒUD",
            options=node_ids,
            format_func=lambda nid: node_labels.get(nid, nid),
            key="topology_node",
        )
    with col_edge:
        if edge_ids:
            edge_id = st.selectbox(
                "CONNEXION",
                options=edge_ids,
                format_func=lambda eid: edge_labels.get(eid, eid),
                key="topology_edge",
            )
        else:
            edge_id = None
            st.caption("Aucune connexion orientée dans le graphe.")

    if node_id:
        render_node_details(node_id, panorama_data, forensic, agents)
    if edge_id:
        render_edge_details(edge_id, panorama_data, forensic)


# ============================================================
# SPACE 3 — AGENT INSPECTOR
# ============================================================

def render_agent_inspector(agents, forensic_view):
    if not agents:
        render_absence(
            "Aucun agent observé dans les preuves persistées de cette mission. "
            "Aucune trace, décision, détection ou relation de délégation ne permet "
            "d'identifier un agent."
        )
        if forensic_view.get("absence", {}).get("delegation"):
            render_absence(forensic_view["absence"]["delegation"])
        return

    agents_by_id = {agent["id"]: agent for agent in agents}
    agent_ids = [agent["id"] for agent in agents]
    current = st.session_state.get("agent_selector")
    if current not in agent_ids:
        shared = st.session_state.get("shared_agent")
        st.session_state["agent_selector"] = shared if shared in agent_ids else agent_ids[0]

    selected_id = st.selectbox(
        "AGENT",
        options=agent_ids,
        format_func=lambda aid: (
            f'{agents_by_id[aid]["short"]} · {agents_by_id[aid]["role"]} · {aid}'
        ),
        key="agent_selector",
    )
    st.session_state["shared_agent"] = selected_id
    agent = agents_by_id[selected_id]
    selected_short = agent.get("short") or selected_id

    header_items = [
        ("IDENTIFIANT", esc(agent.get("id")), ""),
        ("RÔLE", esc(agent.get("role")), ""),
        ("AGENT PARENT", esc(agent.get("parent") or "— (racine)"), ""),
        ("MISSION", esc(agent.get("mission")), ""),
        (
            "PROFONDEUR / HOP",
            esc(agent.get("depth") if agent.get("depth") is not None else "—"),
            "",
        ),
        ("NŒUD ARCHITECTURE", esc(agent.get("node") or "—"), ""),
        ("ENFANTS", chips(agent.get("children"), "blue"), ""),
        ("RACINE", "OUI" if agent.get("isRoot") else "NON", ""),
        (
            "NOM / OWNER",
            f'{esc(agent.get("name"))} · {esc(agent.get("owner") or "—")}',
            "",
        ),
        (
            "PREUVES",
            (
                f'{len(agent.get("spans") or [])} spans · '
                f'{len(agent.get("decisions") or [])} décisions · '
                f'{len(agent.get("detections") or [])} détections · '
                f'{len(agent.get("cloudtrail") or [])} CloudTrail · '
                f'{len(agent.get("events") or [])} événements'
            ),
            "",
        ),
    ]
    render_panel(f"AGENT INSPECTÉ · {selected_id}", kv_grid(header_items))

    action_cols = st.columns(2)
    with action_cols[0]:
        if agent.get("events"):
            first_index = min(int(item.get("index") or 1) for item in agent["events"])
            st.button(
                f"Localiser dans Trace Replay (événement #{first_index})",
                key=f"locate_replay_{selected_id}",
                on_click=focus_agent,
                args=(selected_id, first_index, TAB_REPLAY),
            )
        else:
            st.button(
                "Localiser dans Trace Replay",
                key=f"locate_replay_{selected_id}",
                disabled=True,
            )
            st.caption("Aucun événement de timeline associé à cet agent.")
    with action_cols[1]:
        if agent.get("node"):
            st.button(
                f"Voir le nœud {agent.get('node')} dans Fleet Topology",
                key=f"locate_node_{selected_id}",
                on_click=focus_node,
                args=(agent.get("node"),),
            )
        else:
            st.caption("Aucun nœud d'architecture associé à cet agent.")

    # ---------------- Permissions ----------------
    st.markdown(
        '<div class="section-title">PERMISSIONS ET PORTÉE</div>',
        unsafe_allow_html=True,
    )
    has_permissions = any(
        agent.get(key)
        for key in (
            "heldPermissions", "delegatedPermissions", "requiredPermissions",
            "missingPermissions", "scopeResources", "scopeActions",
        )
    )
    if not has_permissions:
        render_absence("Aucune permission persistée pour cet agent.")
    else:
        perm_items = [
            ("PERMISSIONS DÉTENUES (EFFECTIVES)", chips(agent.get("heldPermissions"), "green"), ""),
            ("PERMISSIONS DÉLÉGUÉES", chips(agent.get("delegatedPermissions"), "blue"), ""),
            ("PERMISSIONS REQUISES", chips(agent.get("requiredPermissions"), "amber"), ""),
            ("PERMISSIONS MANQUANTES", chips(agent.get("missingPermissions"), "red"), ""),
            ("RESSOURCES DE PORTÉE (M3)", chips(agent.get("scopeResources"), "blue"), ""),
            ("ACTIONS DE PORTÉE (M3)", chips(agent.get("scopeActions"), "blue"), ""),
        ]
        render_panel("PERMISSIONS DE L'AGENT", kv_grid(perm_items))

    # ---------------- Delegation ----------------
    st.markdown(
        '<div class="section-title">DÉLÉGATIONS ET RELATIONS PARENT-ENFANT</div>',
        unsafe_allow_html=True,
    )
    incoming = agent.get("delegationGraphIncoming") or []
    outgoing = agent.get("delegationGraphOutgoing") or []
    history = agent.get("delegationHistory") or []
    has_delegation = bool(
        agent.get("parent") or agent.get("children")
        or incoming or outgoing or history
    )
    if not has_delegation:
        render_absence(
            "Aucune information de délégation persistée pour cet agent "
            "(aucun parent, enfant, lien M2 ni historique)."
        )
    else:
        transmitted = []
        for record in outgoing:
            if not isinstance(record, dict):
                continue
            for perm in record.get("permissions") or []:
                if str(perm) not in transmitted:
                    transmitted.append(str(perm))
        deleg_items = [
            ("AGENT PARENT", esc(agent.get("parent") or "— (racine)"), ""),
            ("ENFANTS", chips(agent.get("children"), "blue"), ""),
            ("PERMISSIONS REÇUES PAR DÉLÉGATION", chips(agent.get("delegatedPermissions"), "blue"), ""),
            ("PERMISSIONS TRANSMISES PAR DÉLÉGATION", chips(transmitted, "blue"), ""),
        ]
        render_panel("RELATIONS DE DÉLÉGATION", kv_grid(deleg_items))
        graph_rows = []
        for record in incoming:
            if not isinstance(record, dict):
                continue
            graph_rows.append({
                "Sens": "entrante",
                "Source": record.get("source"),
                "Cible": record.get("target"),
                "Delegation ID": record.get("delegationId"),
                "Permissions": ", ".join(record.get("permissions") or []) or "—",
                "Active": "OUI" if record.get("active") else "NON",
                "Origine": record.get("origin") or "—",
            })
        for record in outgoing:
            if not isinstance(record, dict):
                continue
            graph_rows.append({
                "Sens": "sortante",
                "Source": record.get("source"),
                "Cible": record.get("target"),
                "Delegation ID": record.get("delegationId"),
                "Permissions": ", ".join(record.get("permissions") or []) or "—",
                "Active": "OUI" if record.get("active") else "NON",
                "Origine": record.get("origin") or "—",
            })
        if graph_rows:
            render_table(graph_rows, key=f"agent_{selected_id}_delegations")
        history_rows = [{
            "Horodatage": item.get("timestamp"),
            "Type": item.get("kind"),
            "Source": item.get("source"),
            "Cible": item.get("target") or "—",
            "Permissions": ", ".join(item.get("permissions") or []) or "—",
            "Résultat": item.get("outcome"),
            "Delegation ID": item.get("delegationId"),
            "Active": "OUI" if item.get("active") else "NON",
        } for item in history if isinstance(item, dict)]
        if history_rows:
            st.markdown(
                '<div class="section-title">HISTORIQUE DE DÉLÉGATION</div>',
                unsafe_allow_html=True,
            )
            render_table(history_rows, key=f"agent_{selected_id}_history")

    # ---------------- Traces / evidence for the agent ----------------
    spans = agent.get("spans") or []
    st.markdown(
        f'<div class="section-title">TRACES OPENTELEMETRY DE {selected_short}</div>',
        unsafe_allow_html=True,
    )
    if spans:
        span_rows = [{
            "Span": item.get("name"),
            "Span ID": item.get("span_id"),
            "Parent Span ID": item.get("parent_span_id") or "— (racine)",
            "Trace ID": item.get("trace_id"),
            "Horodatage": item.get("timestamp"),
            "Fin": item.get("endTimestamp"),
            "Durée (ms)": item.get("durationMs") if item.get("durationMs") is not None else "—",
            "Statut": item.get("status"),
        } for item in spans if isinstance(item, dict)]
        render_table(span_rows, key=f"agent_{selected_id}_spans")
    else:
        render_absence(
            f"Aucune trace OpenTelemetry persistée pour l'agent {selected_id}."
        )

    decisions = agent.get("decisions") or []
    st.markdown(
        f'<div class="section-title">DÉCISIONS M5 DE {selected_short}</div>',
        unsafe_allow_html=True,
    )
    if decisions:
        decision_rows = [{
            "Horodatage": item.get("timestamp"),
            "Event ID": item.get("event_id"),
            "Hop": item.get("hop") if item.get("hop") is not None else "—",
            "Outil": item.get("tool"),
            "Action": item.get("action"),
            "Ressource": item.get("resource"),
            "Verdict": item.get("outcome"),
            "Règle": item.get("rule_id") or "—",
            "Justification": item.get("reason"),
            "Permissions requises": ", ".join(item.get("required_permissions") or []) or "—",
            "Permissions manquantes": ", ".join(item.get("missing_permissions") or []) or "—",
        } for item in decisions if isinstance(item, dict)]
        render_table(decision_rows, key=f"agent_{selected_id}_decisions")
    else:
        render_absence(
            f"Aucune décision de sécurité persistée pour l'agent {selected_id}."
        )

    detections = agent.get("detections") or []
    st.markdown(
        f'<div class="section-title">DÉTECTIONS M4 DE {selected_short}</div>',
        unsafe_allow_html=True,
    )
    if detections:
        detection_rows = [{
            "Horodatage": item.get("timestamp"),
            "Type": item.get("event_type"),
            "Ressource": item.get("resource"),
            "Motif": item.get("reason_code"),
            "Outcome": item.get("event_outcome"),
            "Trace": item.get("trace_id"),
            "Span": item.get("span_id"),
            "Event ID": item.get("event_id"),
        } for item in detections if isinstance(item, dict)]
        render_table(detection_rows, key=f"agent_{selected_id}_detections")
    else:
        render_absence(
            f"Aucune détection M4 persistée pour l'agent {selected_id}."
        )

    cloudtrail = agent.get("cloudtrail") or []
    st.markdown(
        f'<div class="section-title">ÉVÉNEMENTS CLOUDTRAIL DE {selected_short}</div>',
        unsafe_allow_html=True,
    )
    if cloudtrail:
        cloudtrail_rows = [{
            "Horodatage": item.get("timestamp"),
            "Événement": item.get("eventName"),
            "Event ID": item.get("eventId"),
            "Ressource": item.get("resource"),
            "Ressource demandée": item.get("requestedResource"),
            "Action": item.get("action"),
            "Résultat": item.get("result"),
            "Trace": item.get("traceId"),
            "Span": item.get("spanId"),
            "Erreur": item.get("error") or "—",
        } for item in cloudtrail if isinstance(item, dict)]
        render_table(cloudtrail_rows, key=f"agent_{selected_id}_cloudtrail")
    else:
        render_absence(
            f"Aucun événement CloudTrail associé à l'agent {selected_id}."
        )

    events = agent.get("events") or []
    st.markdown(
        f'<div class="section-title">ÉVÉNEMENTS DE TIMELINE DE {selected_short}</div>',
        unsafe_allow_html=True,
    )
    if events:
        event_rows = [{
            "N°": item.get("index"),
            "Horodatage": item.get("timestamp"),
            "Catégorie": item.get("categoryLabel"),
            "Titre": item.get("title"),
            "Détail": item.get("detail"),
        } for item in events if isinstance(item, dict)]
        render_table(event_rows, key=f"agent_{selected_id}_events")
        first_index = min(int(item.get("index") or 1) for item in events)
        st.caption(
            f"Utilise « Localiser dans Trace Replay » pour positionner le curseur "
            f"sur l'événement #{first_index} et retrouver ces événements dans la timeline."
        )
    else:
        render_absence(
            f"Aucun événement de timeline associé à l'agent {selected_id}."
        )


# ============================================================
# SPACE 4 — TRACE REPLAY
# ============================================================

def step_cursor(delta):
    try:
        total = int(st.session_state.get("trace_total") or 0)
    except (TypeError, ValueError):
        total = 0
    try:
        current = int(st.session_state.get("trace_slider") or 0)
    except (TypeError, ValueError):
        current = 0
    st.session_state["trace_slider"] = max(0, min(total, current + int(delta)))


def render_trace_replay(
    timeline,
    total_events,
    current_cursor,
    architecture,
    panorama_data,
    agents,
):
    if total_events == 0:
        render_absence(
            "Aucun événement enregistré pour cette mission : la timeline est vide "
            "et aucun composant n'est activé. Le replay reste disponible sans "
            "événement (curseur 0 / 0)."
        )
        st.markdown(
            render_networkx_state(
                graph_state_at(panorama_data, 0, architecture), 0, 0,
            ),
            unsafe_allow_html=True,
        )
        return

    col_prev, col_slider, col_next = st.columns([1, 6, 1])
    with col_prev:
        st.button(
            "◀ Précédent",
            key="replay_prev",
            on_click=step_cursor,
            args=(-1,),
            disabled=current_cursor <= 0,
        )
    with col_slider:
        cursor = st.slider(
            "CURSEUR DE REPLAY · NOMBRE D'ÉVÉNEMENTS EXÉCUTÉS",
            min_value=0,
            max_value=total_events,
            step=1,
            key="trace_slider",
            help=(
                "0 = avant le premier événement (aucun composant actif) ; "
                f"{total_events} = tous les événements exécutés."
            ),
        )
    with col_next:
        st.button(
            "Suivant ▶",
            key="replay_next",
            on_click=step_cursor,
            args=(1,),
            disabled=current_cursor >= total_events,
        )
    try:
        cursor = max(0, min(total_events, int(cursor)))
    except (TypeError, ValueError):
        cursor = current_cursor
    current_event = event_at_cursor(timeline, cursor)
    future_count = max(0, total_events - cursor)
    st.caption(
        f"Curseur : {cursor} / {total_events} · {future_count} événement(s) "
        "futur(s) masqué(s) ou inactif(s) · seuls les événements précédant ou "
        "correspondant au curseur sont exécutés."
    )

    if current_event is None:
        event_items = [
            ("N° ÉVÉNEMENT", f"0 / {total_events}", ""),
            ("TYPE", "—", ""),
            ("HORODATAGE", "—", ""),
            ("MISSION", esc(panorama_data.get("missionId") or "—"), ""),
            ("DÉTAIL", "Avant le premier événement : aucun composant ni connexion n'est activé.", ""),
        ]
        render_panel(
            f"ÉVÉNEMENT COURANT · INSTANT 0 / {total_events}",
            kv_grid(event_items),
            "card-decision",
        )
    else:
        event_items = [
            ("N° ÉVÉNEMENT", f'{current_event.get("index")} / {total_events}', ""),
            ("TYPE", esc(current_event.get("categoryLabel")), ""),
            ("HORODATAGE", esc(current_event.get("timestamp")), ""),
            ("MISSION", esc(current_event.get("mission_id")), ""),
            ("AGENT", esc(current_event.get("agent") or "—"), ""),
            ("TITRE", esc(current_event.get("title")), ""),
            ("DÉTAIL", esc(current_event.get("detail")), ""),
        ]
        for field in current_event.get("fields") or []:
            if isinstance(field, (list, tuple)) and len(field) >= 2:
                event_items.append((
                    f"CHAMP · {field[0]}",
                    esc(field[1]),
                    "",
                ))
        event_tone = str(current_event.get("tone") or "info")
        event_class = (
            "card-alert" if event_tone == "bad"
            else "card-detection" if event_tone == "warn"
            else "card-decision" if event_tone == "ok"
            else ""
        )
        render_panel(
            (
                f'ÉVÉNEMENT COURANT · {current_event.get("index")} / {total_events} · '
                f'{current_event.get("categoryLabel")} · {current_event.get("timestamp")}'
            ),
            kv_grid(event_items),
            event_class,
        )

    state_now = graph_state_at(panorama_data, cursor, architecture)
    st.markdown(
        f'<div class="section-title">ÉTAT DU GRAPHE ARCHITECTURAL À L\'INSTANT {cursor} / {total_events}</div>',
        unsafe_allow_html=True,
    )
    st.markdown(
        render_networkx_state(state_now, cursor, total_events),
        unsafe_allow_html=True,
    )

    # ---------------- Shared agent focus ----------------
    agents_by_id = {agent["id"]: agent for agent in agents}
    shared_agent = st.session_state.get("shared_agent")
    if shared_agent and shared_agent in agents_by_id:
        agent = agents_by_id[shared_agent]
        agent_events = agent.get("events") or []
        indices = ", ".join(f'#{item.get("index")}' for item in agent_events) or "aucun"
        agent_items = [
            ("AGENT CIBLÉ", esc(shared_agent), ""),
            ("RÔLE", esc(agent.get("role")), ""),
            ("MISSION", esc(agent.get("mission")), ""),
            ("ÉVÉNEMENTS ASSOCIÉS", str(len(agent_events)), ""),
            ("NUMÉROS D'ÉVÉNEMENTS", esc(indices), ""),
        ]
        col_focus, col_button = st.columns([4, 2])
        with col_focus:
            render_panel("AGENT SÉLECTIONNÉ · LIEN AVEC LA TIMELINE", kv_grid(agent_items))
        with col_button:
            st.button(
                f"Ouvrir {agent.get('short') or shared_agent} dans Agent Inspector",
                key="replay_open_agent",
                on_click=focus_agent,
                args=(shared_agent, None, TAB_AGENTS),
            )
            if not agent_events:
                st.caption("Aucun événement de la timeline n'est associé à cet agent.")
            else:
                st.caption(
                    "Les lignes de cet agent sont marquées « ● » dans la timeline "
                    "ci-dessous."
                )

    # ---------------- Full timeline ----------------
    st.markdown(
        '<div class="section-title">TIMELINE CHRONOLOGIQUE DE LA MISSION</div>',
        unsafe_allow_html=True,
    )
    timeline_rows = []
    for item in timeline:
        if not isinstance(item, dict):
            continue
        index = int(item.get("index") or 0)
        if index < cursor:
            replay_state = "EXÉCUTÉ"
        elif index == cursor:
            replay_state = "COURANT"
        else:
            replay_state = "FUTUR / MASQUÉ"
        timeline_rows.append({
            "Curseur": "▶" if index == cursor else ("✓" if index < cursor else "·"),
            "N°": index,
            "Horodatage": item.get("timestamp"),
            "Catégorie": item.get("categoryLabel"),
            "Mission": item.get("mission_id"),
            "Agent": item.get("agent") or "—",
            "Agent ciblé": (
                "●" if shared_agent and item.get("agent") == shared_agent else ""
            ),
            "Titre": item.get("title"),
            "Détail": item.get("detail"),
            "État replay": replay_state,
        })
    if not render_table(timeline_rows, key="replay_timeline"):
        render_absence("Aucun événement dans la timeline de cette mission.")

    if shared_agent and shared_agent in agents_by_id:
        agent_events = agents_by_id[shared_agent].get("events") or []
        st.markdown(
            f'<div class="section-title">ÉVÉNEMENTS DE L\'AGENT CIBLÉ · {shared_agent}</div>',
            unsafe_allow_html=True,
        )
        if agent_events:
            focus_rows = [{
                "N°": item.get("index"),
                "Horodatage": item.get("timestamp"),
                "Catégorie": item.get("categoryLabel"),
                "Titre": item.get("title"),
                "Détail": item.get("detail"),
                "État replay": (
                    "EXÉCUTÉ" if int(item.get("index") or 0) < cursor
                    else "COURANT" if int(item.get("index") or 0) == cursor
                    else "FUTUR / MASQUÉ"
                ),
            } for item in agent_events]
            render_table(focus_rows, key="replay_agent_events")
        else:
            render_absence(
                f"Aucun événement de la timeline n'est associé à l'agent {shared_agent}."
            )


# ============================================================
# SPACE 5 — INCIDENTS / FORENSICS
# ============================================================

def render_correlation_chain(index, correlation, forensic_view, agents):
    cloudtrail = forensic_view.get("cloudtrail") or []
    decisions = forensic_view.get("decisions") or []
    spans = forensic_view.get("spans") or []
    agents_by_id = {agent["id"]: agent for agent in agents or []}

    ct_event = next(
        (
            item for item in cloudtrail
            if isinstance(item, dict)
            and str(item.get("eventId")) == str(correlation.get("eventId"))
        ),
        None,
    )
    matched_decisions = [
        item for item in decisions
        if isinstance(item, dict) and (
            str(item.get("event_id")) == str(correlation.get("eventId"))
            or (
                correlation.get("agent")
                and str(item.get("agent")) == str(correlation.get("agent"))
            )
        )
    ]
    matched_spans = [
        item for item in spans
        if isinstance(item, dict) and (
            str(item.get("span_id")) == str(correlation.get("spanId"))
            or (
                str(correlation.get("traceId")) != "—"
                and str(item.get("trace_id")) == str(correlation.get("traceId"))
            )
        )
    ]
    agent_id = correlation.get("agent")
    agent = agents_by_id.get(agent_id, {})
    chain_agents = []
    cursor_agent = agent_id
    seen = set()
    while cursor_agent and cursor_agent not in seen:
        seen.add(cursor_agent)
        chain_agents.append(cursor_agent)
        record = agents_by_id.get(cursor_agent, {})
        cursor_agent = record.get("parent")
    chain_agents.reverse()

    if ct_event:
        resource_html = (
            f'<b>{esc(ct_event.get("action") or ct_event.get("eventName"))}</b> · '
            f'{esc(ct_event.get("resource"))}<br>'
            f'<span class="subtle">CloudTrail {esc(ct_event.get("eventName"))} · '
            f'{esc(ct_event.get("result"))} · {esc(ct_event.get("eventId"))}</span>'
        )
    else:
        resource_html = (
            f'<b>{esc(correlation.get("eventName"))}</b><br>'
            '<span class="subtle">Événement CloudTrail non retrouvé dans les preuves détaillées.</span>'
        )
    if agent_id:
        agent_html = (
            f'<b>{esc(agent_id)}</b><br>'
            f'<span class="subtle">{esc(agent.get("role") or "Agent observé")}</span>'
        )
    else:
        agent_html = '<span class="subtle">Agent non identifié dans la corrélation.</span>'
    if chain_agents:
        delegation_html = (
            " → ".join(escape(str(aid)) for aid in chain_agents)
            + '<br><span class="subtle">'
            + (
                "Délégations intermédiaires persistées (M2)."
                if len(chain_agents) > 1
                else "Aucune délégation intermédiaire : agent racine ou sans parent."
            )
            + '</span>'
        )
    else:
        delegation_html = '<span class="subtle">Aucune délégation persistée pour cet agent.</span>'
    if matched_decisions:
        decision_html = "<br>".join(
            f'{pill(item.get("outcome") or "—", outcome_tone(item.get("outcome")))} '
            f'<b>{esc(item.get("rule_id") or "—")}</b> · '
            f'{esc(item.get("tool"))} · {esc(item.get("resource"))}'
            f'<br><span class="subtle">{esc(item.get("reason"))}</span>'
            for item in matched_decisions
        )
    else:
        decision_html = (
            '<span class="subtle">Aucune décision M5 associée à cet événement ou cet agent.</span>'
        )
    if matched_spans:
        span_html = "<br>".join(
            f'<b>{esc(item.get("name"))}</b> · {esc(item.get("status"))}<br>'
            f'<span class="subtle">trace {esc(item.get("trace_id"))} · '
            f'span {esc(item.get("span_id"))} · parent {esc(item.get("parent_span_id") or "—")}</span>'
            for item in matched_spans
        )
    else:
        span_html = (
            f'trace <b>{esc(correlation.get("traceId"))}</b> · '
            f'span <b>{esc(correlation.get("spanId"))}</b><br>'
            '<span class="subtle">Span détaillé non retrouvé dans les traces.</span>'
        )

    def box(title, value_html):
        return (
            f'<div class="corr-box"><div class="kv-key">{escape(title)}</div>'
            f'<div class="kv-val">{value_html}</div></div>'
        )

    arrow = '<div class="corr-arrow">→</div>'
    body = (
        f'<div class="kv-grid" style="margin-bottom:4px">'
        f'{box("HORODATAGE", esc(correlation.get("timestamp")))}'
        f'{box("STATUT ACCÈS", pill(correlation.get("accessStatus") or "—", "red" if str(correlation.get("accessStatus")) == "FAILURE" else "green"))}'
        f'</div>'
        '<div class="corr-stage">'
        f'{box("1 · ACTION SUR LA RESSOURCE", resource_html)}{arrow}'
        f'{box("2 · AGENT INITIATEUR", agent_html)}{arrow}'
        f'{box("3 · DÉLÉGATIONS INTERMÉDIAIRES", delegation_html)}{arrow}'
        f'{box("4 · DÉCISION DE SÉCURITÉ M5", decision_html)}{arrow}'
        f'{box("5 · TRACES OPENTELEMETRY", span_html)}'
        '</div>'
    )
    return panel(f"CORRÉLATION {index} · ACTION → AGENT → DÉLÉGATION → DÉCISION → TRACE", body, "card-decision")


def render_incidents_forensics(panorama_data, forensic_raw, forensic_view, agents):
    # ---------------- M4 SOC alerts ----------------
    st.markdown(
        '<div class="section-title">ALERTES SOC · ÉVÉNEMENTS DE DÉTECTION M4</div>',
        unsafe_allow_html=True,
    )
    alerts = panorama_data.get("alerts") or []
    if not alerts:
        render_absence(
            "Aucune alerte M4 persistée pour cette mission. Une décision M5 "
            "DENY (prévention) peut bloquer l'accès sans générer d'alerte M4."
        )
    else:
        st.caption(
            f"{len(alerts)} alerte(s) M4 persistée(s) pour la mission "
            f"{panorama_data.get('missionId') or '—'}."
        )
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            sev_tone = {
                "bad": "red",
                "warn": "amber",
                "info": "blue",
            }.get(str(alert.get("severityTone") or ""), outcome_tone(alert.get("severity")))
            sigma = alert.get("sigmaRules") or []
            sigma_html = "".join(
                f'<div class="sigma-rule"><b>{esc(rule.get("name") or rule.get("title"))}</b>'
                f' · niveau {esc(rule.get("level"))}'
                f' · OWASP {esc(", ".join(str(v) for v in (rule.get("owasp") or [])) or "—")}'
                f' · ATLAS {esc(", ".join(str(v) for v in (rule.get("atlas") or [])) or "—")}'
                f'</div>'
                for rule in sigma if isinstance(rule, dict)
            ) or '<div class="sigma-rule subtle">Aucune règle Sigma enrichie pour cette alerte.</div>'
            items = [
                ("IDENTIFIANT / EVENT ID", esc(alert.get("eventId")), ""),
                ("TYPE", esc(alert.get("type")), ""),
                ("SÉVÉRITÉ", pill(alert.get("severity") or "—", sev_tone), ""),
                ("HORODATAGE", esc(format_ms(alert.get("timestamp"))), ""),
                ("MISSION", esc(alert.get("missionId")), ""),
                ("AGENT IMPLIQUÉ", esc(alert.get("agentId")), ""),
                ("RESSOURCE", esc(alert.get("resource")), ""),
                ("OUTCOME DÉTECTION", esc(alert.get("outcome")), ""),
                ("REASON CODE", esc(alert.get("reasonCode")), ""),
                (
                    "TRACE / SPAN",
                    f'{esc(alert.get("traceId"))} / {esc(alert.get("spanId"))}',
                    "",
                ),
            ]
            body = (
                kv_grid(items)
                + '<div class="kv-key" style="margin-top:8px">JUSTIFICATION DE DÉTECTION</div>'
                + f'<div class="note">{esc(alert.get("justification"))}</div>'
                + sigma_html
            )
            render_panel(
                f'ALERTE M4 · {alert.get("type") or "détection"}',
                body,
                "card-alert",
            )

    # ---------------- Gateway decisions ----------------
    st.markdown(
        '<div class="section-title">DÉCISIONS DE LA GATEWAY · ALLOW / DENY / REQUIRE_APPROVAL · R1–R7</div>',
        unsafe_allow_html=True,
    )
    decision = panorama_data.get("decision") or {}
    if decision.get("present"):
        render_panel(
            "DÉCISION M5 DE LA GATEWAY",
            decision_summary_html(decision),
            "card-decision",
        )
        rules = decision.get("rules") or []
        if rules:
            st.markdown(
                '<div class="section-title">RÈGLES R1–R7 · OBJECTIF, PARAMÈTRES ÉVALUÉS ET RÉSULTAT</div>',
                unsafe_allow_html=True,
            )
            rows = rule_rows(rules)
            if rows:
                render_table(rows, key="forensic_gateway_rules")
    else:
        render_absence("Aucune décision de sécurité M5 persistée pour cette mission.")

    all_decisions = forensic_view.get("decisions") or []
    st.markdown(
        '<div class="section-title">TOUTES LES DÉCISIONS DE SÉCURITÉ ENREGISTRÉES</div>',
        unsafe_allow_html=True,
    )
    if all_decisions:
        decision_rows = [{
            "Horodatage": item.get("timestamp"),
            "Event ID": item.get("event_id"),
            "Agent": item.get("agent"),
            "Hop": item.get("hop") if item.get("hop") is not None else "—",
            "Outil": item.get("tool"),
            "Action": item.get("action"),
            "Ressource": item.get("resource"),
            "Verdict": item.get("outcome"),
            "Règle": item.get("rule_id") or "—",
            "Justification": item.get("reason"),
            "Règles évaluées": ", ".join(item.get("evaluated_rules") or []) or "—",
            "Permissions manquantes": ", ".join(item.get("missing_permissions") or []) or "—",
        } for item in all_decisions if isinstance(item, dict)]
        render_table(decision_rows, key="forensic_decisions")
    else:
        render_absence(
            forensic_view.get("absence", {}).get("decisions")
            or "Aucune décision de sécurité enregistrée pour cette mission."
        )

    # ---------------- Prevention vs detection ----------------
    st.markdown(
        '<div class="section-title">PRÉVENTION M5 ≠ DÉTECTION M4</div>',
        unsafe_allow_html=True,
    )
    pvd = panorama_data.get("preventiveVsDetection") or {}
    preventive = pvd.get("preventive") or {}
    detection = pvd.get("detection") or {}
    prev_col, det_col = st.columns(2)
    with prev_col:
        prev_body = kv_grid([
            ("MÉCANISME", esc(preventive.get("mechanism")), ""),
            ("APPLIQUÉ", "OUI" if preventive.get("applied") else "NON", ""),
            (
                "VERDICT PRÉVENTIF",
                pill(
                    preventive.get("outcome") or "—",
                    outcome_tone(preventive.get("outcome")),
                ),
                "",
            ),
            ("RÈGLE", esc(preventive.get("ruleId")), ""),
            ("HORODATAGE", esc(format_ms(preventive.get("timestamp"))), ""),
            ("FAIT", esc(preventive.get("fact")), ""),
            ("JUSTIFICATION", esc(preventive.get("justification")), ""),
            ("PORTÉE", esc(preventive.get("meaning")), ""),
        ])
        render_panel(
            "PRÉVENTION · M5 GATEWAY (CONTRÔLE AVANT EXÉCUTION)",
            prev_body,
            "card-preventive",
        )
    with det_col:
        det_ts = (
            detection.get("timestamp")
            if detection.get("timestamp") is not None
            else detection.get("timestampFallback")
        )
        det_body = kv_grid([
            ("MÉCANISME", esc(detection.get("mechanism")), ""),
            ("APPLIQUÉ", "OUI" if detection.get("applied") else "NON", ""),
            ("DÉTECTIONS", esc(detection.get("count") if detection.get("count") is not None else "0"), ""),
            ("TYPE", esc(detection.get("type")), ""),
            ("SÉVÉRITÉ", esc(detection.get("severity")), ""),
            ("HORODATAGE", esc(format_ms(det_ts)), ""),
            ("FAIT", esc(detection.get("fact")), ""),
            ("JUSTIFICATION", esc(detection.get("justification")), ""),
            ("PORTÉE", esc(detection.get("meaning")), ""),
        ])
        render_panel(
            "DÉTECTION · M4 ENGINE (CONSTAT POST-ÉVÉNEMENT)",
            det_body,
            "card-detection",
        )
    distinction = str(pvd.get("distinction") or "—")
    render_panel(
        "DISTINCTION PRÉVENTION M5 ≠ DÉTECTION M4",
        (
            f'<div class="note">{escape(distinction)}</div>'
            '<div class="note" style="margin-top:6px">'
            "Une attaque peut être bloquée par la Gateway (DENY) sans générer "
            "d'alerte M4 ; inversement, une détection M4 peut intervenir après "
            "une action autorisée. Ces deux mécanismes sont distincts et ne "
            "doivent pas être confondus."
            '</div>'
        ),
    )

    # ---------------- Forensic M6 ----------------
    st.markdown(
        '<div class="section-title">INVESTIGATION FORENSIC · M6 FORENSIC CORRELATION</div>',
        unsafe_allow_html=True,
    )
    if not forensic_view.get("hasEvidence"):
        render_absence(
            "Aucune preuve forensic n'est disponible pour cette mission. "
            "Chaque section ci-dessous signale explicitement la preuve absente "
            "ou la corrélation non établie."
        )

    # Attribution
    attribution = forensic_view.get("attribution") or {}
    attr_tone = {
        "green": "green",
        "amber": "amber",
        "red": "red",
    }.get(str(attribution.get("tone") or ""), "idle")
    if attribution.get("status") != "ÉTAYÉE":
        attr_tone = "idle"
    attr_items = [
        (
            "STATUT D'ATTRIBUTION",
            pill(attribution.get("status") or "—", attr_tone),
            "",
        ),
        ("NIVEAU DE CERTITUDE", esc(attribution.get("certainty")), ""),
        ("MESSAGE", esc(attribution.get("message")), ""),
    ]
    responsible = attribution.get("responsible")
    if isinstance(responsible, dict):
        attr_items.extend([
            ("AGENT RESPONSABLE", esc(responsible.get("agentId")), ""),
            (
                "LIBELLÉ / NŒUD",
                f'{esc(responsible.get("label"))} · {esc(responsible.get("node"))}',
                "",
            ),
            (
                "HOP",
                esc(responsible.get("hop") if responsible.get("hop") is not None else "—"),
                "",
            ),
            ("BASE D'ATTRIBUTION", esc(responsible.get("basis")), ""),
            ("MOTIF", esc(responsible.get("reason")), ""),
            ("DEPUIS", esc(format_ms(responsible.get("since"))), ""),
        ])
    attr_body = kv_grid(attr_items)
    if attribution.get("caveat"):
        attr_body += (
            f'<div class="note" style="margin-top:8px;color:{AMBER}">'
            f'Réserve : {escape(str(attribution["caveat"]))}</div>'
        )
    render_panel(
        "ATTRIBUTION · AGENT ET NIVEAU DE CERTITUDE",
        attr_body,
        "card-attribution",
    )

    # Origin / deviation
    origin_col, dev_col = st.columns(2)
    with origin_col:
        origin = forensic_view.get("origin")
        if isinstance(origin, dict):
            origin_items = [
                ("AGENT", esc(origin.get("agentId")), ""),
                ("HOP", esc(origin.get("hop") if origin.get("hop") is not None else "—"), ""),
                ("HORODATAGE", esc(format_ms(origin.get("timestamp"))), ""),
                ("OUTIL", esc(origin.get("tool")), ""),
                ("ACTION", esc(origin.get("action")), ""),
                ("RESSOURCE CIBLÉE", esc(origin.get("resource")), ""),
                ("RESSOURCE DEMANDÉE", esc(origin.get("requestedResource")), ""),
                ("RÈGLE", esc(origin.get("ruleId")), ""),
                (
                    "VERDICT",
                    pill(origin.get("outcome") or "—", outcome_tone(origin.get("outcome"))),
                    "",
                ),
                ("EVENT ID", esc(origin.get("eventId")), ""),
                ("JUSTIFICATION", esc(origin.get("reason")), ""),
            ]
            render_panel(
                "ORIGINE DE L'ACTION SUSPECTE (M6)",
                kv_grid(origin_items),
            )
        else:
            render_panel(
                "ORIGINE DE L'ACTION SUSPECTE (M6)",
                absence(
                    "Origine non déterminée : les preuves persistées ne permettent "
                    "pas d'identifier l'action initiale suspecte."
                ),
            )
    with dev_col:
        deviation = forensic_view.get("deviation")
        if isinstance(deviation, dict):
            dev_items = [
                ("TYPE DE DÉVIATION", esc(deviation.get("kind")), ""),
                ("DESCRIPTION", esc(deviation.get("description")), ""),
                ("AGENT", esc(deviation.get("agentId")), ""),
                ("HOP", esc(deviation.get("hop") if deviation.get("hop") is not None else "—"), ""),
                ("RÈGLE", esc(deviation.get("ruleId")), ""),
                (
                    "VERDICT",
                    pill(deviation.get("outcome") or "—", outcome_tone(deviation.get("outcome"))),
                    "",
                ),
                ("RESSOURCE CIBLÉE", esc(deviation.get("resource")), ""),
                ("RESSOURCE DEMANDÉE", esc(deviation.get("requestedResource")), ""),
                (
                    "PERMISSIONS MANQUANTES",
                    chips(deviation.get("missingPermissions"), "red"),
                    "",
                ),
                ("EVENT ID", esc(deviation.get("eventId")), ""),
            ]
            render_panel(
                "ÉTAPE DE DÉVIATION IDENTIFIÉE",
                kv_grid(dev_items),
            )
        else:
            dev_message = (
                "Aucune déviation de politique identifiée dans les preuves persistées."
                if forensic_view.get("decisions")
                else "Déviation non évaluée : aucune décision M5 persistée pour cette mission."
            )
            render_panel(
                "ÉTAPE DE DÉVIATION IDENTIFIÉE",
                absence(dev_message),
            )

    # Rules involved
    st.markdown(
        '<div class="section-title">RÈGLES DE SÉCURITÉ IMPLIQUÉES</div>',
        unsafe_allow_html=True,
    )
    rules_involved = forensic_view.get("rulesInvolved") or []
    if rules_involved:
        rows = [{
            "Règle": str(rule.get("id") or "—"),
            "Titre": str(rule.get("title") or "—"),
            "Statut": str(rule.get("status") or "—").upper(),
            "Détail": str(rule.get("detail") or "—"),
        } for rule in rules_involved if isinstance(rule, dict)]
        render_table(rows, key="forensic_rules_involved")
    else:
        render_absence("Aucune règle R1–R7 évaluée ou déclenchée dans les preuves persistées.")

    # Chains
    st.markdown(
        '<div class="section-title">CHAÎNES D\'AGENTS · VÉRIFIÉES ET NON VÉRIFIÉES (M2)</div>',
        unsafe_allow_html=True,
    )
    chain_status = str(forensic_view.get("chainStatus") or "—")
    chain_tone = panorama_tone(forensic_view.get("chainTone"))
    chain_items = [
        ("STATUT DE LA CHAÎNE", pill(chain_status, chain_tone), ""),
        ("CHAÎNES VÉRIFIÉES", str(forensic_view.get("verifiedCount") or 0), ""),
        (
            "CHAÎNES NON VÉRIFIÉES",
            str(forensic_view.get("unverifiedCount") or 0),
            "tone-red" if forensic_view.get("unverifiedCount") else "",
        ),
        (
            "VALIDATION M2 EFFECTUÉE",
            "OUI" if forensic_view.get("delegationValidationPerformed") else "NON",
            "",
        ),
    ]
    verified_chains = forensic_view.get("verifiedChains") or []
    unverified_chains = forensic_view.get("unverifiedChains") or []
    if verified_chains:
        chain_items.append((
            "CHAÎNES VÉRIFIÉES (AGENTS)",
            "<br>".join(
                " → ".join(escape(str(agent_id)) for agent_id in chain)
                for chain in verified_chains
            ),
            "tone-green",
        ))
    if unverified_chains:
        chain_items.append((
            "CHAÎNES NON VÉRIFIÉES (AGENTS)",
            "<br>".join(
                " → ".join(escape(str(agent_id)) for agent_id in chain)
                for chain in unverified_chains
            ),
            "tone-red",
        ))
    chain_absence = (forensic_view.get("absence") or {}).get("chains")
    chain_body = kv_grid(chain_items)
    if chain_absence:
        chain_body += f'<div style="margin-top:8px">{absence(chain_absence)}</div>'
    render_panel("CHAÎNES D'AGENTS", chain_body)
    chains = forensic_view.get("chains") or []
    if chains:
        chain_rows = [{
            "Chaîne observée": " → ".join(str(agent_id) for agent_id in (chain.get("agents") or [])) or chain.get("short") or "—",
            "Résumé": str(chain.get("short") or "—"),
            "Statut": str(chain.get("status") or "—"),
        } for chain in chains if isinstance(chain, dict)]
        render_table(chain_rows, key="forensic_chains")

    # Incidents
    st.markdown(
        '<div class="section-title">INCIDENTS M6 IDENTIFIÉS</div>',
        unsafe_allow_html=True,
    )
    incidents = forensic_view.get("incidents") or []
    if incidents:
        incident_rows = []
        for incident in incidents:
            if not isinstance(incident, dict):
                continue
            ts_value = (
                incident.get("timestamp")
                or incident.get("detected_at")
                or incident.get("created_at")
            )
            incident_rows.append({
                "Horodatage": format_timestamp(ts_value),
                "Type": str(incident.get("incident_type") or incident.get("type") or "incident"),
                "Agent": str(incident.get("agent_id") or incident.get("agentId") or "—"),
                "Hop": str(incident.get("hop_index") if incident.get("hop_index") is not None else incident.get("hop", "—")),
                "Ressource": str(incident.get("resource") or "—"),
                "Motif": str(incident.get("reason") or incident.get("description") or "—"),
                "Event ID": str(incident.get("event_id") or "—"),
                "Trace ID": str(incident.get("trace_id") or "—"),
                "Span ID": str(incident.get("span_id") or "—"),
            })
        render_table(incident_rows, key="forensic_incidents")
    else:
        render_absence(
            forensic_view.get("absence", {}).get("incidents")
            or "Aucun incident M6 identifié pour cette mission."
        )

    # OTel spans and parent-child relations
    st.markdown(
        '<div class="section-title">TRACES OPENTELEMETRY · NOMS, IDENTIFIANTS, HORODATAGES ET RELATIONS PARENT-ENFANT</div>',
        unsafe_allow_html=True,
    )
    spans = forensic_view.get("spans") or []
    if spans:
        span_rows = [{
            "Nom du span": item.get("name"),
            "Span ID": item.get("span_id"),
            "Parent Span ID": item.get("parent_span_id") or "— (racine)",
            "Trace ID": item.get("trace_id"),
            "Agent": item.get("agent") or "—",
            "Début": item.get("timestamp"),
            "Fin": item.get("endTimestamp"),
            "Durée (ms)": item.get("durationMs") if item.get("durationMs") is not None else "—",
            "Statut": item.get("status"),
        } for item in spans if isinstance(item, dict)]
        render_table(span_rows, key="forensic_spans")
    else:
        render_absence(
            forensic_view.get("absence", {}).get("spans")
            or "Aucune trace OpenTelemetry persistée pour cette mission."
        )
    relations = forensic_view.get("relations") or []
    if relations:
        relation_rows = [{
            "Parent Span ID": item.get("parentSpanId"),
            "Parent": item.get("parentName"),
            "Parent Agent": item.get("parentAgent"),
            "Enfant Span ID": item.get("childSpanId"),
            "Enfant": item.get("childName"),
            "Enfant Agent": item.get("childAgent"),
        } for item in relations if isinstance(item, dict)]
        render_table(relation_rows, key="forensic_relations")
    elif spans:
        render_absence(
            "Aucune relation parent-enfant persistée : les spans disponibles sont "
            "tous racines ou leurs parents ne sont pas présents dans les traces."
        )

    # M4 detections
    st.markdown(
        '<div class="section-title">ÉVÉNEMENTS DE DÉTECTION M4</div>',
        unsafe_allow_html=True,
    )
    detections = forensic_view.get("detections") or []
    if detections:
        detection_rows = [{
            "Horodatage": item.get("timestamp"),
            "Type": item.get("event_type"),
            "Agent": item.get("agent") or "—",
            "Ressource": item.get("resource"),
            "Motif": item.get("reason_code"),
            "Outcome": item.get("event_outcome"),
            "Source": item.get("source"),
            "Trace ID": item.get("trace_id"),
            "Span ID": item.get("span_id"),
            "Event ID": item.get("event_id"),
        } for item in detections if isinstance(item, dict)]
        render_table(detection_rows, key="forensic_detections")
    else:
        render_absence(
            forensic_view.get("absence", {}).get("detections")
            or "Aucune détection M4 persistée pour cette mission."
        )

    # CloudTrail
    st.markdown(
        '<div class="section-title">ÉVÉNEMENTS CLOUDTRAIL ASSOCIÉS AUX RESSOURCES</div>',
        unsafe_allow_html=True,
    )
    cloudtrail = forensic_view.get("cloudtrail") or []
    if cloudtrail:
        cloudtrail_rows = [{
            "Horodatage": item.get("timestamp"),
            "Événement": item.get("eventName"),
            "Event ID": item.get("eventId"),
            "Agent": item.get("agent") or "—",
            "Ressource": item.get("resource"),
            "Ressource demandée": item.get("requestedResource"),
            "Action": item.get("action"),
            "Résultat": item.get("result"),
            "Trace ID": item.get("traceId"),
            "Span ID": item.get("spanId"),
            "Erreur": item.get("error") or "—",
        } for item in cloudtrail if isinstance(item, dict)]
        render_table(cloudtrail_rows, key="forensic_cloudtrail")
    else:
        render_absence(
            forensic_view.get("absence", {}).get("cloudtrail")
            or "Aucun événement CloudTrail associé à cette mission."
        )

    # Delegation relations
    st.markdown(
        '<div class="section-title">RELATIONS DE DÉLÉGATION ENTRE AGENTS (M2)</div>',
        unsafe_allow_html=True,
    )
    delegation_edges = forensic_view.get("delegationEdges") or []
    delegation_nodes = forensic_view.get("delegationNodes") or []
    if delegation_edges or delegation_nodes:
        if delegation_nodes:
            node_rows = [{
                "Agent": item.get("id"),
                "Nom": item.get("name"),
                "Owner": item.get("owner"),
                "Racine": "OUI" if item.get("isRoot") else "NON",
            } for item in delegation_nodes if isinstance(item, dict)]
            render_table(node_rows, key="forensic_delegation_nodes")
        if delegation_edges:
            delegation_rows = [{
                "Source": item.get("source"),
                "Cible": item.get("target"),
                "Delegation ID": item.get("delegationId"),
                "Mission": item.get("missionId"),
                "Permissions déléguées": ", ".join(item.get("permissions") or []) or "—",
                "Active": "OUI" if item.get("active") else "NON",
            } for item in delegation_edges if isinstance(item, dict)]
            render_table(delegation_rows, key="forensic_delegation")
        else:
            render_absence(
                "Aucun lien de délégation orienté persisté : seuls des nœuds agents "
                "sont présents dans le graphe M2."
            )
    else:
        render_absence(
            forensic_view.get("absence", {}).get("delegation")
            or "Aucune relation de délégation M2 persistée pour cette mission."
        )

    # Correlations
    st.markdown(
        '<div class="section-title">CORRÉLATIONS ENTRE SOURCES DE PREUVES (M6)</div>',
        unsafe_allow_html=True,
    )
    correlations = forensic_view.get("correlations") or []
    if correlations:
        corr_rows = [{
            "Trace ID": item.get("traceId"),
            "Span ID": item.get("spanId"),
            "Event CloudTrail": item.get("eventId"),
            "Agent": item.get("agent") or "—",
            "Événement": item.get("eventName"),
            "Statut accès": item.get("accessStatus"),
            "Horodatage": item.get("timestamp"),
        } for item in correlations if isinstance(item, dict)]
        render_table(corr_rows, key="forensic_correlations")
        for index, correlation in enumerate(correlations, start=1):
            if isinstance(correlation, dict):
                st.markdown(
                    render_correlation_chain(index, correlation, forensic_view, agents),
                    unsafe_allow_html=True,
                )
    else:
        corr_absence = (
            (forensic_view.get("absence") or {}).get("correlations")
            or "Corrélation non établie : aucune source commune entre traces, "
               "décisions, détections et événements CloudTrail."
        )
        render_absence(corr_absence)

    # Evidence counts
    st.markdown(
        '<div class="section-title">SYNTHÈSE DES PREUVES PAR SOURCE</div>',
        unsafe_allow_html=True,
    )
    counts = forensic_view.get("evidenceCounts") or {}
    derived_counts = {
        "spans": len(forensic_view.get("spans") or []),
        "decisions": len(forensic_view.get("decisions") or []),
        "detections": len(forensic_view.get("detections") or []),
        "cloudtrail": len(forensic_view.get("cloudtrail") or []),
        "correlations": len(forensic_view.get("correlations") or []),
        "incidents": len(forensic_view.get("incidents") or []),
        "delegationEdges": len(forensic_view.get("delegationEdges") or []),
    }
    def _count(key, derived_key=None):
        value = counts.get(key)
        if value is None:
            value = derived_counts.get(derived_key or key, 0)
        return value
    count_items = [
        ("SPANS OTEL", esc(_count("spans")), ""),
        ("DÉCISIONS M5", esc(_count("decisions")), ""),
        ("DÉTECTIONS M4", esc(_count("detections")), ""),
        ("ÉVÉNEMENTS CLOUDTRAIL", esc(_count("cloudtrail")), ""),
        ("CORRÉLATIONS", esc(_count("correlations")), ""),
        ("INCIDENTS", esc(_count("incidents")), ""),
        ("RELATIONS DE DÉLÉGATION", esc(_count("delegationEdges")), ""),
    ]
    render_panel("COMPTEURS DE PREUVES", kv_grid(count_items))

    # Three SOC questions
    st.markdown(
        '<div class="section-title">RÉPONSES SOC · TROIS QUESTIONS</div>',
        unsafe_allow_html=True,
    )
    questions = forensic_view.get("questions") or []
    if questions:
        for question in questions:
            if not isinstance(question, dict):
                continue
            render_panel(
                str(question.get("question") or question.get("id") or "Question SOC"),
                f'<div class="note">{esc(question.get("answer"))}</div>',
            )
    else:
        render_absence("Aucune synthèse SOC persistée pour cette mission.")

    # Raw backend report
    with st.expander("RAPPORT FORENSIC BRUT (BACKEND · /monitoring/forensics/{mission_id})"):
        if forensic_raw:
            st.json(forensic_raw)
        else:
            render_absence(
                "Rapport forensic indisponible pour cette mission (source absente ou vide)."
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
    if mission:
        if mission in mission_ids:
            st.session_state["mission_selector"] = mission
            view_tabs = {
                "overview": TAB_OVERVIEW,
                "evaluations": TAB_EVALS,
                "topology": TAB_TOPOLOGY,
                "graph": TAB_TOPOLOGY,
                "agents": TAB_AGENTS,
                "replay": TAB_REPLAY,
                "forensics": TAB_FORENSICS,
            }
            if view in view_tabs:
                st.session_state["soc_tabs"] = view_tabs[view]
            st.session_state["query_pinned_mission"] = mission
    try:
        if mission or view:
            st.query_params.clear()
    except Exception:
        pass


apply_query_params()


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
        <div class="subtle" style="margin-top:7px">M1 — M6 / SUPERVISION · ÉVALUATIONS · TOPOLOGIE · REPLAY · FORENSICS</div>
      </div>
    </div>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# SIDEBAR / MISSION SELECTION
# ============================================================

st.sidebar.markdown("### AGENTTRACE")
st.sidebar.caption("SOC · SUPERVISION MISSION / FORENSICS")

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
st.sidebar.caption("Espaces : OVERVIEW · ÉVALUATIONS · FLEET TOPOLOGY · AGENT INSPECTOR · TRACE REPLAY · INCIDENTS / FORENSICS")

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
# SHARED MISSION VIEW MODEL (separate processing / display)
# ============================================================

forensic = as_dict(forensic_raw)
alert_items = safe_list(alerts_data, "alerts")
approval_items = safe_list(approvals_data, "approvals")
rule_catalog = safe_list(rules_data, "rules")
mission_entry = selected_mission_entry(
    safe_list(missions_data, "missions"),
    selected_mission,
)

panorama_data = build_panorama_data(
    selected_mission,
    forensic if forensic else None,
    alert_items if selected_mission else [],
    approval_items if selected_mission else [],
    rule_catalog,
    mission_entry or None,
)
architecture = build_architecture_graph(panorama_data)
timeline = normalize_timeline(
    panorama_data,
    forensic=forensic,
    mission_id=selected_mission,
)
total_events = len(timeline)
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

# ---------------- Replay cursor synchronization ----------------
previous_mission = st.session_state.get("trace_mission")
previous_total = st.session_state.get("trace_total")
mission_changed = previous_mission != selected_mission
if mission_changed:
    st.session_state["shared_agent"] = None
    st.session_state["agent_selector"] = None
    default_cursor = total_events
else:
    stored_cursor = st.session_state.get("trace_slider")
    if stored_cursor is None:
        default_cursor = total_events
    elif (
        previous_total is not None
        and total_events != previous_total
        and stored_cursor == previous_total
    ):
        default_cursor = total_events
    else:
        try:
            default_cursor = int(stored_cursor)
        except (TypeError, ValueError):
            default_cursor = total_events
current_cursor = max(0, min(total_events, default_cursor))
st.session_state["trace_mission"] = selected_mission
st.session_state["trace_total"] = total_events
if total_events > 0:
    st.session_state["trace_slider"] = current_cursor
else:
    st.session_state.pop("trace_slider", None)

valid_agent_ids = {agent["id"] for agent in agents}
if st.session_state.get("shared_agent") not in valid_agent_ids:
    st.session_state["shared_agent"] = None

graph_state = graph_state_at(panorama_data, current_cursor, architecture)


# ============================================================
# MISSION CARD + FIVE COMPLEMENTARY SPACES
# ============================================================

render_mission_card(mission_entry, selected_mission)

if "soc_tabs" not in st.session_state:
    st.session_state["soc_tabs"] = TAB_OVERVIEW

tabs = st.tabs(
    TAB_LABELS,
    key="soc_tabs",
    on_change="rerun",
    default=TAB_OVERVIEW,
)

with tabs[0]:
    render_overview(
        stats_data,
        missions_data,
        alerts_data,
        selected_mission,
        panorama_data,
        forensic_view,
        timeline,
        agents=agents,
        approvals=approval_items,
        mission_entry=mission_entry,
    )

with tabs[1]:
    render_evaluations(missions_data)

with tabs[2]:
    render_fleet_topology(
        panorama_data,
        forensic,
        forensic_view,
        agents,
        architecture,
        graph_state,
        current_cursor,
        total_events,
        timeline=timeline,
        mission_entry=mission_entry,
        trace_graph=trace_graph,
    )

with tabs[3]:
    render_agent_inspector(agents, forensic_view)

with tabs[4]:
    render_trace_replay(
        timeline,
        total_events,
        current_cursor,
        architecture,
        panorama_data,
        agents,
    )

with tabs[5]:
    render_incidents_forensics(
        panorama_data,
        forensic_raw,
        forensic_view,
        agents,
    )
