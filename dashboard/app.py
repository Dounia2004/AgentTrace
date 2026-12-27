import hashlib
import json
import os
import sys
from datetime import datetime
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
    build_audit_report_html,
    build_evaluation_csv,
    build_evaluation_rows,
    build_evaluations_table_html,
    build_key_stats_html,
    build_performance_html,
    build_performance_overview,
    filter_evaluation_rows,
)
from panorama import build_panorama_data, build_panorama_html


# ============================================================
# CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="AgentTrace | Panorama · Évaluations · Performance",
    page_icon="◈",
    layout="wide",
    initial_sidebar_state="collapsed",
)

API_URL = os.getenv("AGENTTRACE_API_URL", "http://localhost:8000").rstrip("/")
MONITORING_TOKEN = os.getenv("AGENTTRACE_MONITORING_TOKEN", "")
REFRESH_SECONDS = max(
    1.0,
    float(os.getenv("AGENTTRACE_DASHBOARD_REFRESH_SECONDS", "2")),
)
EVAL_RECENT_ROWS = 10

HEADERS = {
    "X-AgentTrace-Monitoring-Token": MONITORING_TOKEN
}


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
        margin: 18px 0 8px 0;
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
        min-width: 1080px;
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
    .ev-ts {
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
    .ev-audit-cell { min-width: 230px; }
    .ev-audit-btn {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 7px 10px;
        border-radius: 6px;
        border: 1px solid #725528;
        background: #1a1610;
        color: #e5a542;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9px;
        font-weight: 700;
        letter-spacing: .7px;
        text-decoration: none;
        white-space: nowrap;
        transition: background .12s ease, border-color .12s ease, color .12s ease;
    }
    .ev-audit-btn:hover {
        background: #e5a542;
        border-color: #e5a542;
        color: #17120a;
        text-decoration: none;
    }
    .ev-audit-sub {
        color: #6f7b88;
        font-size: 8.5px;
        margin-top: 4px;
        white-space: nowrap;
    }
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

    .au-panel {
        background: #0d1116;
        border: 1px solid #29313a;
        border-radius: 10px;
        padding: 16px 18px 18px 18px;
        margin-top: 14px;
    }
    .au-head {
        display: flex;
        justify-content: space-between;
        align-items: flex-start;
        gap: 14px;
    }
    .au-eyebrow {
        color: #e5a542;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9.5px;
        font-weight: 700;
        letter-spacing: 1.3px;
    }
    .au-title {
        color: #e6e9ed;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 14px;
        font-weight: 700;
        margin-top: 5px;
    }
    .au-window {
        color: #6f7b88;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8.5px;
        letter-spacing: .4px;
        margin-top: 6px;
    }
    .au-chips {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
        margin-top: 8px;
    }
    .au-close {
        flex: 0 0 auto;
        display: inline-flex;
        align-items: center;
        padding: 6px 9px;
        border-radius: 5px;
        border: 1px solid #3a4654;
        background: #151b21;
        color: #9aa5b1;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8.5px;
        font-weight: 700;
        letter-spacing: .6px;
        text-decoration: none;
        white-space: nowrap;
    }
    .au-close:hover {
        color: #e6e9ed;
        border-color: #e5a542;
        text-decoration: none;
    }
    .au-decision {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 8px 12px;
        background: #101419;
        border: 1px solid #29313a;
        border-left: 3px solid #e5a542;
        border-radius: 8px;
        padding: 10px 14px;
        margin-top: 12px;
        font-size: 11px;
        color: #cfd6de;
    }
    .au-decision-text b { color: #e6e9ed; }
    .au-decision-reason {
        flex-basis: 100%;
        color: #84909c;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9px;
    }
    .au-sections {
        display: flex;
        flex-direction: column;
        gap: 12px;
        margin-top: 12px;
    }
    .au-card {
        background: #101419;
        border: 1px solid #29313a;
        border-radius: 10px;
        padding: 14px 16px;
    }
    .au-card-head {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 9px;
        border-bottom: 1px solid #1e2730;
        padding-bottom: 9px;
    }
    .au-card-num {
        width: 24px;
        height: 24px;
        border-radius: 50%;
        background: #1a222c;
        border: 1px solid #3a4654;
        color: #e5a542;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9px;
        font-weight: 700;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        flex: 0 0 auto;
    }
    .au-card-head h3 {
        margin: 0;
        color: #e6e9ed;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 10.5px;
        font-weight: 700;
        letter-spacing: 1.2px;
    }
    .au-card-badge { margin-left: auto; }
    .au-card-body { padding-top: 10px; }
    .au-badge {
        display: inline-flex;
        align-items: center;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8.5px;
        font-weight: 700;
        letter-spacing: .5px;
        padding: 3px 7px;
        border-radius: 4px;
        border: 1px solid #3a4654;
        background: #151b21;
        color: #9aa5b1;
        white-space: nowrap;
    }
    .au-badge.au-tone-ok { color: #52bd8b; border-color: #285b45; background: #0f1815; }
    .au-badge.au-tone-bad { color: #e16b6b; border-color: #663b3b; background: #1a1113; }
    .au-badge.au-tone-warn { color: #e5a542; border-color: #725528; background: #1a1610; }
    .au-badge.au-tone-info { color: #6e9ed6; border-color: #2f4a68; background: #0f151d; }
    .au-sub {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        color: #84909c;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8.5px;
        letter-spacing: .9px;
        text-transform: uppercase;
        margin: 12px 0 6px 0;
        padding-top: 8px;
        border-top: 1px dashed #1e2730;
    }
    .au-card-body > .au-sub:first-child {
        margin-top: 0;
        padding-top: 0;
        border-top: none;
    }
    .au-count {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        min-width: 20px;
        height: 18px;
        padding: 0 5px;
        border-radius: 4px;
        background: #1a222c;
        border: 1px solid #3a4654;
        color: #cfd6de;
        font-size: 8.5px;
    }
    .au-empty {
        color: #71808e;
        font-size: 10.5px;
        font-style: italic;
        padding: 4px 0;
    }
    .au-item {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 6px;
        padding: 5px 0;
        border-bottom: 1px solid #1a2129;
        font-size: 10.5px;
        color: #cfd6de;
    }
    .au-item:last-child { border-bottom: none; }
    .au-dim { color: #84909c; font-size: 9.5px; }
    .au-mono { font-family: 'IBM Plex Mono', monospace; font-size: 9.5px; }
    .au-node-row {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
        margin: 2px 0 4px 0;
    }
    .au-node-chip {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 5px 8px;
        border-radius: 5px;
        border: 1px solid #2f3b47;
        background: #0d1116;
        color: #e6e9ed;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9px;
    }
    .au-root {
        padding: 1px 4px;
        border-radius: 3px;
        border: 1px solid #725528;
        color: #e5a542;
        font-size: 7.5px;
        letter-spacing: .5px;
    }
    .au-kv {
        display: grid;
        grid-template-columns: 130px minmax(0, 1fr);
        gap: 8px;
        padding: 5px 0;
        border-bottom: 1px solid #1a2129;
        font-size: 10.5px;
    }
    .au-kv:last-child { border-bottom: none; }
    .au-k {
        color: #84909c;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8.5px;
        letter-spacing: .8px;
        text-transform: uppercase;
        padding-top: 1px;
    }
    .au-v {
        color: #cfd6de;
        min-width: 0;
        overflow-wrap: anywhere;
    }
    .au-agent {
        background: #0d1116;
        border: 1px solid #29313a;
        border-left: 3px solid #e16b6b;
        border-radius: 8px;
        padding: 10px 12px;
    }
    .au-agent-name {
        color: #e6e9ed;
        font-weight: 700;
        font-size: 12px;
        margin-bottom: 6px;
    }
    .au-tl-item {
        display: grid;
        grid-template-columns: 96px 14px minmax(0, 1fr);
        gap: 10px;
        padding: 5px 0;
    }
    .au-tl-time {
        color: #95a1ae;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 9px;
        white-space: nowrap;
        padding-top: 2px;
    }
    .au-tl-dot {
        width: 9px;
        height: 9px;
        border-radius: 50%;
        margin: 4px auto 0 auto;
        background: #4a5868;
        box-shadow: 0 0 0 3px #101419;
    }
    .au-tl-ok { background: #52bd8b; }
    .au-tl-bad { background: #e16b6b; }
    .au-tl-warn { background: #e5a542; }
    .au-tl-info { background: #6e9ed6; }
    .au-tl-body {
        border-left: 1px solid #1e2730;
        padding: 0 0 8px 10px;
        margin-left: -10px;
        min-width: 0;
    }
    .au-tl-item:last-child .au-tl-body {
        border-left-color: transparent;
        padding-bottom: 0;
    }
    .au-tl-top {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 7px;
    }
    .au-tl-kind {
        padding: 1px 5px;
        border-radius: 3px;
        border: 1px solid #3a4654;
        background: #151b21;
        color: #9aa5b1;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 7.5px;
        letter-spacing: .6px;
    }
    .au-tl-title {
        color: #e6e9ed;
        font-size: 10.5px;
        font-weight: 600;
    }
    .au-tl-detail {
        color: #84909c;
        font-size: 9.5px;
        margin-top: 3px;
        overflow-wrap: anywhere;
    }
    .au-finding {
        background: #0d1116;
        border: 1px solid #29313a;
        border-left: 3px solid #3a4654;
        border-radius: 7px;
        padding: 8px 10px;
        margin-bottom: 7px;
    }
    .au-finding:last-child { margin-bottom: 0; }
    .au-finding.au-tone-bad { border-left-color: #e16b6b; }
    .au-finding.au-tone-warn { border-left-color: #e5a542; }
    .au-finding.au-tone-info { border-left-color: #6e9ed6; }
    .au-finding-head {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 7px;
        margin-bottom: 4px;
    }
    .au-finding-title {
        color: #e6e9ed;
        font-size: 11px;
        font-weight: 600;
    }
    .au-finding-line {
        color: #aeb8c4;
        font-size: 10px;
        line-height: 1.45;
        overflow-wrap: anywhere;
    }
    .au-finding-ids {
        color: #6f7b88;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8.5px;
        margin-top: 4px;
        overflow-wrap: anywhere;
    }
    .au-ev-item {
        background: #0d1116;
        border: 1px solid #1e2730;
        border-radius: 6px;
        padding: 7px 9px;
        margin-bottom: 6px;
    }
    .au-ev-item:last-child { margin-bottom: 0; }
    .au-ev-title {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 6px;
        color: #e6e9ed;
        font-size: 10.5px;
        font-weight: 600;
    }
    .au-ev-meta {
        color: #84909c;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 8.5px;
        line-height: 1.5;
        margin-top: 3px;
        overflow-wrap: anywhere;
    }
    @media (max-width: 900px) {
        .au-kv { grid-template-columns: 1fr; gap: 2px; }
        .au-tl-item { grid-template-columns: 74px 12px minmax(0, 1fr); }
        .au-card-badge { margin-left: 0; }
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


def mission_items_of(data):
    return [item for item in safe_list(data, "missions") if isinstance(item, dict)]


def mission_ids_from(data):
    ids = []
    for item in mission_items_of(data):
        mission_id = item.get("mission_id")
        if isinstance(mission_id, str) and mission_id and mission_id not in ids:
            ids.append(mission_id)
    return ids


def selected_mission_entry(missions, mission_id):
    if not mission_id:
        return {}
    for item in mission_items_of(missions):
        if item.get("mission_id") == mission_id:
            return item
    return {}


def live_signature(*payloads):
    return hashlib.sha256(
        json.dumps(payloads, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()


# ============================================================
# DATA LOADING
# ============================================================

missions_data, missions_error = api_get("/monitoring/missions")
mission_ids = mission_ids_from(missions_data)
selected_mission = mission_ids[0] if mission_ids else None

alerts_data, _alerts_error = api_get(
    "/monitoring/alerts",
    params={"limit": 200, "offset": 0},
)
approvals_data, _approvals_error = api_get("/monitoring/approvals")
rules_data, _rules_error = api_get("/monitoring/rules")
forensic_raw, forensic_error = (
    api_get(f"/monitoring/forensics/{selected_mission}")
    if selected_mission
    else (None, None)
)
forensic_data = as_dict(forensic_raw)
mission_entry = selected_mission_entry(missions_data, selected_mission)

panorama_data = build_panorama_data(
    selected_mission,
    forensic_data,
    safe_list(alerts_data, "alerts"),
    safe_list(approvals_data, "approvals"),
    safe_list(rules_data, "rules"),
    mission_entry,
)

raw_audit_param = st.query_params.get("audit")
if isinstance(raw_audit_param, (list, tuple)):
    raw_audit_param = raw_audit_param[0] if raw_audit_param else None
audit_requested = (
    raw_audit_param.strip() if isinstance(raw_audit_param, str) else ""
)
audit_mission = audit_requested if audit_requested in mission_ids else None
audit_error = None
audit_report_html = ""
if audit_requested and not audit_mission:
    audit_error = f"Mission introuvable dans le registre : {audit_requested}"
elif audit_mission:
    if audit_mission == selected_mission:
        audit_forensic_raw, audit_forensic_error = forensic_raw, forensic_error
    else:
        audit_forensic_raw, audit_forensic_error = api_get(
            f"/monitoring/forensics/{audit_mission}"
        )
    if audit_forensic_error:
        audit_error = (
            f"Rapport forensic indisponible pour {audit_mission} : "
            f"{audit_forensic_error}"
        )
    else:
        audit_forensic = as_dict(audit_forensic_raw)
        audit_panorama = build_panorama_data(
            audit_mission,
            audit_forensic,
            safe_list(alerts_data, "alerts"),
            safe_list(approvals_data, "approvals"),
            safe_list(rules_data, "rules"),
            selected_mission_entry(missions_data, audit_mission),
        )
        audit_report_html = build_audit_report_html(
            audit_panorama,
            audit_forensic,
            safe_list(approvals_data, "approvals"),
        )
if not audit_mission:
    st.session_state.pop("audit_scrolled", None)

st.session_state["live_signature"] = live_signature(
    missions_data,
    alerts_data,
    approvals_data,
    rules_data,
    forensic_raw,
)


# ============================================================
# HEADER
# ============================================================

st.markdown(
    """
    <div class="topline">
      <div>
        <div class="brand">AGENT<span>TRACE</span></div>
        <div class="eyebrow">VUE PANORAMIQUE · ÉVALUATIONS · PERFORMANCE</div>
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
# AUTO REFRESH — always reflects the latest persisted missions
# ============================================================

@st.fragment(run_every=REFRESH_SECONDS)
def auto_refresh_status(selected_mission):
    live_missions, _ = _request("/monitoring/missions")
    live_ids = mission_ids_from(live_missions)
    live_selected = (
        selected_mission
        if selected_mission in live_ids
        else (live_ids[0] if live_ids else None)
    )
    live_alerts, _ = _request(
        "/monitoring/alerts",
        params={"limit": 200, "offset": 0},
    )
    live_approvals, _ = _request("/monitoring/approvals")
    live_rules, _ = _request("/monitoring/rules")
    live_forensic, _ = (
        _request(f"/monitoring/forensics/{live_selected}")
        if live_selected
        else (None, None)
    )
    signature = live_signature(
        live_missions,
        live_alerts,
        live_approvals,
        live_rules,
        live_forensic,
    )
    if signature != st.session_state.get("live_signature"):
        st.session_state["live_signature"] = signature
        api_get.clear()
        st.rerun(scope="app")

    checked = datetime.now().strftime("%H:%M:%S")
    mission_label = selected_mission or "—"
    st.markdown(
        f"""
        <div class="livebar">
          <span class="live-dot"></span>
          <span>LIVE · RAFRAÎCHISSEMENT AUTOMATIQUE {REFRESH_SECONDS:g}s</span>
          <span class="live-meta">Dernière vérification {checked} · Dernière mission {mission_label}</span>
        </div>
        """,
        unsafe_allow_html=True,
    )


auto_refresh_status(selected_mission)


if not MONITORING_TOKEN:
    st.error(
        "AGENTTRACE_MONITORING_TOKEN absent. "
        "Configure le secret dans l'environnement du dashboard."
    )

if missions_error:
    st.warning(f"Registre des missions indisponible : {missions_error}")


# ============================================================
# PANORAMA — auto-refreshed detailed animated panoramic view
# ============================================================

def render_panorama(panorama_data, selected_mission, forensic_error):
    st.markdown(
        '<div class="section-title">VISUALISATION PANORAMIQUE DÉTAILLÉE · 5 COULOIRS · SCÈNE ANIMÉE</div>',
        unsafe_allow_html=True,
    )
    if not selected_mission:
        st.info(
            "Aucune mission avec preuve persistée disponible : "
            "la vue panoramique apparaîtra dès la première mission enregistrée."
        )
        return
    if forensic_error:
        st.warning(
            f"Rapport forensic indisponible pour {selected_mission} : {forensic_error}"
        )
    components.html(
        build_panorama_html(data=panorama_data),
        height=850,
        scrolling=False,
    )


# ============================================================
# ÉVALUATIONS — auto-refreshed toolbar and evaluation table
# ============================================================

def render_evaluations(
    missions_data,
    audit_mission=None,
    audit_report_html="",
    audit_error=None,
):
    mission_items = [
        item for item in safe_list(missions_data, "missions")
        if isinstance(item, dict)
    ]
    rows = build_evaluation_rows(mission_items)
    if "eval_f_search" not in st.session_state:
        st.session_state["eval_f_search"] = ""

    with st.container(key="eval_toolbar"):
        t_cols = st.columns(
            [1.0, 1.0, 0.85, 0.85, 1.45],
            vertical_alignment="bottom",
        )
        with t_cols[0]:
            columns_mode = st.selectbox(
                "COLONNES",
                [COLUMNS_ALL, COLUMNS_ESSENTIAL],
                key="eval_columns",
            )
        with t_cols[2]:
            density = st.selectbox(
                "DENSITÉ",
                [DENSITY_COMPACT, DENSITY_COMFORT],
                key="eval_density",
            )
        with t_cols[4]:
            search = st.text_input(
                "RECHERCHE",
                key="eval_f_search",
                placeholder="Rechercher mission, scénario, outil…",
                label_visibility="collapsed",
            )
        filtered = filter_evaluation_rows(rows, search=search)
        active_filters = 1 if str(search or "").strip() else 0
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

    visible_rows = filtered[:EVAL_RECENT_ROWS]
    visible_note = ""
    if len(filtered) > len(visible_rows):
        visible_note = (
            f"{len(visible_rows)} plus récentes · recherche et export CSV "
            "sur tout l'historique"
        )
    st.markdown(
        build_evaluations_table_html(
            visible_rows,
            columns_mode=columns_mode,
            density=density,
            total_rows=len(rows),
            visible_note=visible_note,
        ),
        unsafe_allow_html=True,
    )
    if audit_error:
        st.warning(audit_error)
    elif audit_report_html:
        st.markdown(audit_report_html, unsafe_allow_html=True)
        if st.session_state.get("audit_scrolled") != audit_mission:
            st.session_state["audit_scrolled"] = audit_mission
            components.html(
                """
                <script>
                (function () {
                  var delays = [120, 450, 900, 1600];
                  delays.forEach(function (delay) {
                    setTimeout(function () {
                      try {
                        var el = window.parent.document.getElementById('journal-audit');
                        if (el) el.scrollIntoView({behavior: 'auto', block: 'start'});
                      } catch (err) {}
                    }, delay);
                  });
                })();
                </script>
                """,
                height=0,
                scrolling=False,
            )


# ============================================================
# PERFORMANCE — system overview and key statistics
# ============================================================

def render_performance(missions_data):
    mission_items = [
        item for item in safe_list(missions_data, "missions")
        if isinstance(item, dict)
    ]
    overview = build_performance_overview(mission_items)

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
# SINGLE PAGE — AGENT TRACE STORE, ÉVALUATIONS THEN PERFORMANCE
# ============================================================

render_panorama(panorama_data, selected_mission, forensic_error)

render_evaluations(
    missions_data,
    audit_mission=audit_mission,
    audit_report_html=audit_report_html,
    audit_error=audit_error,
)

render_performance(missions_data)
