# AgentTrace

Security, traceability and forensic framework for multi-agent AI systems.

AgentTrace controls what an AI agent is allowed to do, enforces least-privilege
delegation between agents, blocks out-of-scope tool calls at an MCP gateway,
detects abusive behaviour, and reconstructs verifiable evidence for each mission.

## Architecture (M1 - M6)

| Layer | Role | Code |
|---|---|---|
| M1 - Identity & IdP | Agent registry (owner, authorized tools), short-lived mission JWTs (HS256) | `backend/app/modules/identity/` |
| M3 - Intent compiler | Turns a natural-language request into restricted constraints. Deterministic by default; optional local Ollama provider only proposes constraints, deterministic code validates them. Ambiguous or sensitive requests require human validation. | `backend/app/modules/intent/`, `backend/app/modules/approvals/`, `backend/app/modules/missions/` |
| M2 - Attenuated delegation | RFC 8693 token exchange, parent/child permission attenuation, monotonicity, maximum delegation depth | `backend/app/modules/delegation/`, `backend/app/modules/token_exchange/` |
| M5 - MCP Gateway & policy engine | Intercepts every MCP tool call and evaluates OPA/Rego rules R1-R7: `ALLOW`, `REQUIRE_APPROVAL`, `DENY` | `lab/mcp_tools/server.py`, `lab/gateway/service.py`, `lab/gateway/opa_client.py`, `lab/gateway/policies/agenttrace.rego` |
| Execution | MCP tools (`list_resources`, `read_resource`, `write_resource`), simulated S3 resources (`cloud-sim`) and CloudTrail-format audit events (`GetObject` / `PutObject`), human approval workflow | `lab/cloud_sim/`, `lab/agents/graph.py`, `backend/app/modules/approvals/` |
| M4 - Detection | Five Sigma rules mapped to OWASP/ATLAS (excessive permissions, unauthorized access, delegation escalation, prompt injection, expired permission reuse); mappings exposed by `/monitoring/rules` and alerts | `lab/detection/` |
| Audit & forensics | OpenTelemetry spans, decision journal, detections and CloudTrail events persisted in PostgreSQL; mission-scoped correlation, agent-chain verification, scope incidents; optional local-LLM incident explanation (advisory only, never decides) | `lab/observability/`, `lab/audit/`, `lab/forensics/` |
| M6 - Forensic dashboard | Read-only single-page Streamlit dashboard restricted to three reference elements adapted to persisted missions, ordered: **AGENT TRACE** panoramic detailed view (chronological agent nodes with status-coloured borders, numbered execution-order edges to a gold-bordered AgentTrace Store reporting the real persisted event count and real M2 chain status, never a simulated hash chain, plus the embedded 5-layer animated panorama), **ÉVALUATIONS** auto-refreshed (dark filter panel, toolbar with columns/density/CSV export/search and evaluation table with score pills, tool chips, tool-status bars, session IDs and `Voir` action) and **PERFORMANCE** (30-day Performance Overview dual-axis chart and four key-statistics cards). Backend data comes exclusively from the monitoring API (no direct database access) | `dashboard/app.py` (Streamlit), `dashboard/insights.py` (evaluation rows/filters/CSV, performance overview + charts, key stats, AGENT TRACE STORE graph, evaluation table HTML), `dashboard/soc_model.py` + `dashboard/panorama.py` (mission data preparation and panoramic scene for AGENT TRACE), monitoring endpoints in `backend/app/modules/monitoring/` |

Decisions are deterministic: `ALLOW` executes and is audited, `REQUIRE_APPROVAL`
waits for a human, `DENY` blocks, logs and raises an M4 alert. The LLM never
decides; it can only propose constraints (M3) and explain an incident in
advisory mode (M6).

## Evaluation modes

| Mode | Behaviour |
|---|---|
| B0 | Uncontrolled baseline, no gateway controls (audit only) |
| B1 | Static agent tool permissions |
| B2 | LLM guard verdict (missing verdict => `REQUIRE_APPROVAL`) |
| B3 | Full AgentTrace policy: OPA/Rego rules R1-R7 via the real OPA service |
| B3 + `without_attenuation` | Ablation: delegation attenuation disabled |
| B3 + `without_compiler` | Ablation: compiled intent constraints disabled |

Benchmarks: EF-13 (gateway configurations) and EF-14 (deterministic intent
compiler) in `lab/evaluation/`, reports in `artifacts/`. Attack scenarios
ATTACK-01 to ATTACK-06 live in `lab/scenarios/`.

## Technology stack

Python 3.12, FastAPI, Pydantic, PyJWT, NetworkX, LangGraph, MCP,
OpenTelemetry, OPA 1.4.2 (Rego), PostgreSQL 17 (psycopg), Streamlit,
Pandas/Plotly, Pytest.

## Run with Docker Compose

1. Create the environment file and set strong secrets (32+ characters):

       cp .env.example .env

   Required variables: `JWT_SECRET_KEY`, `HUMAN_APPROVAL_TOKEN`,
   `AGENTTRACE_MONITORING_TOKEN`, `POSTGRES_PASSWORD`.

2. Build and start the stack:

       docker compose up -d --build

3. Services:

   | Service | URL | Notes |
   |---|---|---|
   | `agenttrace-api` | http://127.0.0.1:8000 (docs: `/docs`) | Runs in mode B3 with OPA at `http://opa:8181`, persists evidence to PostgreSQL |
   | `opa` | http://127.0.0.1:8181 | Loads `lab/gateway/policies/agenttrace.rego` |
   | `agenttrace-dashboard` | http://127.0.0.1:8502 | Single-page Streamlit dashboard ordered AGENT TRACE (panoramic detailed view), ÉVALUATIONS (auto-refreshed filter panel + table), PERFORMANCE (overview + key statistics), auto-refresh every 2s by default, authenticated with `AGENTTRACE_MONITORING_TOKEN` |
   | `postgres` | internal only | Data volume `pgdata` (decision_log, detection_events, cloudtrail_events, otel_spans) |

The API container runs with `AGENTTRACE_DEMO_MODE=true` to expose the local
demonstration endpoints (ATTACK-01 and the M2 delegation chain).

## Run locally (without Docker)

    source .venv/bin/activate
    pip install -r requirements.txt

    # OPA is required for mode B3 and for the B3 tests:
    docker compose up -d opa

    uvicorn backend.app.main:app --reload --host 0.0.0.0 --port 8000

    # SOC dashboard (optional):
    AGENTTRACE_API_URL=http://127.0.0.1:8000 \
    AGENTTRACE_MONITORING_TOKEN=... \
    streamlit run dashboard/app.py

`OPA_URL` defaults to `http://127.0.0.1:8181` (published OPA port). Docker
Compose overrides it to `http://opa:8181` for the API container.

PostgreSQL persistence is disabled when `POSTGRES_HOST` is unset; the
in-memory stores are then used.

## Demo

Run the local ATTACK-01 scenario (reads `confidentiel.txt` while the mission
only requested `rapport_public.txt`) and get the forensic report:

    curl -s -X POST http://127.0.0.1:8000/forensics/demo/local/attack-01 \
         -H "X-AgentTrace-Demo: 1"

In mode B3 the gateway returns `DENY` (rule R3), the CloudTrail event is
`FAILURE`, an `unauthorized_access` detection is emitted and surfaced as a
`high` severity alert in the SOC console.

Run the attenuated M2 delegation chain (level 0 → level 1 → level 2):

    curl -s -X POST http://127.0.0.1:8000/forensics/demo/local/delegation-chain \
         -H "X-AgentTrace-Demo: 1"

The endpoint creates three agents, two delegations and two RFC 8693 token
exchanges, then executes `read_resource` as the level-2 agent. The response
is the mission forensic report: the M2 graph has 3 nodes and 2 active edges,
the observed agent chain is verified against the delegation graph, the
level-2 decision is `ALLOW` at hop 2, CloudTrail records `GetObject` `SUCCESS`
with no incident, and `scope_escalation_blocked` is `true` (a token exchange
requesting wider scope is rejected). The mission becomes the selected mission
in the dashboard and its M2 chain appears in the AGENT TRACE graph.

### SOC dashboard (Streamlit + NetworkX)

The dashboard is an interactive SOC supervision, visualization and forensic
investigation interface. It consumes only the monitoring API exposed by the
backend (never the databases directly), authenticated with
`X-AgentTrace-Monitoring-Token`: `/monitoring/stats`, `/monitoring/missions`,
`/monitoring/alerts`, `/monitoring/forensics/{mission_id}`, plus
`/monitoring/rules` and `/monitoring/approvals`.

Data processing is separated from display:

- `dashboard/soc_model.py` holds the NetworkX model and all data preparation:
  `build_architecture_graph` (directed 5-layer graph), `graph_state_at`
  (graph state at a replay instant), `normalize_timeline` (chronological
  events), `inspect_node` / `inspect_edge` (component and connection details),
  `agents_inventory` (agents, permissions, delegations, traces),
  `forensic_sections` (correlations, chains, attribution, explicit absences)
  and the attack-story builders `build_mission_context`,
  `build_attack_calls`, `build_verdict`, `build_profile_comparison`,
  `build_correlation_timeline` and `build_three_phase_story` (the model
  feeding the single A-to-Z narrative).
- `dashboard/panorama.py` builds the mission-scoped panorama data
  (`build_panorama_data`) and the embedded interactive HTML scene
  (`build_panorama_html`). The monitoring token is never exposed to the
  iframe and embedded JSON is safely escaped.
- `dashboard/insights.py` holds the pure builders and self-contained
  HTML/SVG renderers for the added dashboard elements: `build_evaluation_rows`
  / `filter_evaluation_rows` / `build_evaluation_csv` (scores, tool chips,
  tool-status rates, filters, CSV export), `build_performance_overview` /
  `build_performance_html` / `build_key_stats_html` (30-day dual-axis chart
  and four key-statistics cards), and `build_agent_trace_graph` /
  `build_trace_graph_html` / `build_evaluations_table_html` (AGENT TRACE
  STORE graph and evaluation table).
- `dashboard/app.py` renders the single page (AGENT TRACE panoramic detailed
  view, auto-refreshed ÉVALUATIONS, PERFORMANCE), owns API fetching/caching,
  the sidebar mission selection, query-param links (`?mission=...&view=...`)
  and the periodic refresh.

#### Mission selection and controlled refresh

Persisted missions are loaded automatically from `/monitoring/missions` with
their identifier, attack scenario, security profile (`B0`–`B3`), execution
date, persisted evidence counts and per-decision `tool_events`
(`tool`, `outcome`, `rule_id`) aggregated from the decision journal payloads.
The newest mission is selected automatically (including when an attack is
launched from AgentTrace), and the sidebar selector loads every associated
dataset used by AGENT TRACE. Links from the evaluation table
(`?mission=<id>&view=graph` for `Voir`) pin that mission and open the AGENT
TRACE tab before the query string is cleared; otherwise a newly persisted
mission is auto-selected on live refresh. All views are filtered by `mission_id` so
evidence from different executions is never mixed.

A live fragment polls the monitoring API every
`AGENTTRACE_DASHBOARD_REFRESH_SECONDS` (2 seconds by default) and compares a
SHA-256 signature of stats, missions, alerts, approvals, rules, the selected
mission forensic report and selection. The Streamlit cache is cleared and the
page reruns only when that signature changes, so new missions and events
appear without a manual reload and without excessive API calls or duplicate
events. Network errors, unavailable sources, missing token and missions
without data produce explicit messages.

#### Single-page layout

The Streamlit app intentionally renders a single page containing only the
three reference dashboard elements, adapted to real persisted AgentTrace
missions (no fabricated data), in this order:

| Section | Content |
|---|---|
| **1. AGENT TRACE** | Detailed panoramic view of the mission selected in the sidebar: AGENT TRACE STORE graph (chronological agent nodes with status-coloured borders, numbered execution-order edges to a gold-bordered store reporting the real persisted event count and real M2 validation status) followed by the embedded 5-layer animated panorama (`build_panorama_html`) |
| **2. ÉVALUATIONS** | Auto-refreshed dark filter panel (ÉVALUATION ID, NOM DE L'ÉVALUATION, OUTIL SUIVI, PLAGE DE SCORE, STATUT OUTIL, RÉINITIALISER), toolbar (COLONNES, active-filter/row counter, DENSITÉ, EXPORTER CSV, RECHERCHE) and evaluation table of persisted missions with score pills, tool chips, tool-status progress/percentage/count, session ID and `Voir` action |
| **3. PERFORMANCE** | 30-day Performance Overview chart (purple proofs area, blue missions bars, green evaluations line, dual axes, legend) and four key-statistics cards |

The live fragment polls the monitoring API every `AGENTTRACE_DASHBOARD_REFRESH_SECONDS`
(2s by default); when missions, alerts, approvals, rules or the selected
mission forensic report change, the cache is cleared and the page reruns, so
the ÉVALUATIONS table and PERFORMANCE cards always reflect the latest persisted
data. The former OVERVIEW, FLEET TOPOLOGY, AGENT INSPECTOR, TRACE REPLAY and
INCIDENTS / FORENSICS tabs were removed; `dashboard/soc_model.py` and
`dashboard/panorama.py` remain as data-rendering layers for the AGENT TRACE
section (`build_panorama_data`, `build_panorama_html`, `agents_inventory`,
`normalize_timeline`, `forensic_sections`).

#### ÉVALUATIONS — auto-refreshed evaluation table

The ÉVALUATIONS and PERFORMANCE sections adapt the reference dashboard
elements to real persisted AgentTrace missions (no fabricated data).

The PERFORMANCE section (at the end of the page) contains:

- **Performance Overview (30 last days)** — the window ends at today's UTC
  date or the latest persisted activity, whichever is later. Each mission
  contributes one point on its last-activity day: **preuves** = spans +
  decisions + M4 detections + CloudTrail events (smooth purple area on the
  left axis), **missions** = missions active that day (blue bars on the right
  axis), **évaluations** = missions with a determinate score (green line and
  dots on the right axis). Legend totals and the window label (`28 nov. →
  27 déc.`) are computed from the same rows; an empty window shows an explicit
  absence message.
- **Statistiques clés** — four cards: missions evaluated in the window,
  proofs traced, unique scenarios observed, and security profiles observed
  (the note lists only profiles actually present, e.g. `B0 · B3 observés`).

The ÉVALUATIONS section (auto-refreshed) contains:

- **Filtres** — dark panel with ÉVALUATION ID (`mission_id`), NOM DE
  L'ÉVALUATION (scenario or mission name), OUTIL SUIVI (tools from persisted
  `tool_events`, plus `Aucun outil`), PLAGE DE SCORE (`1 · Réussi`,
  `0 · Échec`), STATUT OUTIL (`100% · Succès`, `0% · Refus`, `Partiel`,
  `Aucun outil`) and RÉINITIALISER.
- **Barre d'outils** — COLONNES (`Toutes les colonnes` / `Colonnes
  essentielles`), active-filter and row counters (`FILTRES · n actif(s) ·
  x/y ligne(s)`), DENSITÉ (`Compacte` / `Confortable`), EXPORTER CSV
  (filtered rows, UTF-8 with BOM) and RECHERCHE (mission, scenario, profile,
  outcome, tools, score reason).
- **Table des évaluations** — columns: Horodatage, Nom (scenario with
  `Profil B*` pill and ATTAQUE / LÉGITIME kind), Essais (number of persisted
  M5 decisions, or 1 for a span-only mission), Score (`1` green / `0` red /
  `—` unscored, with reason tooltip), Outils évalués (per-tool chips: green
  `ALLOW`, red `DENY`, amber `REQUIRE_APPROVAL`, or `Aucun outil utilisé`),
  Statut outil (progress bar, `% succès` computed as ALLOW / total tool
  decisions, cyan call-count badge, detail such as `3/3 ALLOW` or
  `0/1 ALLOW · 1 DENY`), Session ID (`mission_id`) and Actions (`Voir` opens
  the mission as AGENT TRACE panoramic detailed view at the top of the page).
- **Scoring rules adapted to AgentTrace** — an attack scenario (`ATTACK*`)
  scores `1` when blocked (`last_outcome=DENY` or `last_access=FAILURE` or an
  M4 detection without successful access) and `0` when allowed, succeeded or
  pending approval; a legitimate scenario (`LEGIT*`, `M2-*`) scores `1` when
  allowed/succeeded and `0` when refused or pending approval. Missions with
  no evidence, no M5 outcome or an unknown scenario stay unscored (`—`).

#### AGENT TRACE STORE — trace graph

The AGENT TRACE section at the top of the page renders a compact trace graph explaining **who acted, in what order, and what was emitted** for the
selected mission, followed by the detailed panoramic scene:

- **Agent nodes** are ordered chronologically by their first recorded event
  and drawn as dark boxes whose border and status line reflect the actual
  outcome: `BLOQUÉ` (M5 `DENY`, red), `EN ATTENTE` (`REQUIRE_APPROVAL`,
  amber), `FLAGGÉ` (M4 detection, amber), `IMPACT CONFIRMÉ` (M6 incident,
  red), `ACCÈS REFUSÉ` (CloudTrail `FAILURE`, red), `AUTORISÉ`
  (`ALLOW`/`SUCCESS`, green), `OBSERVÉ` (trace/span only, blue) or `INACTIF`
  (no recorded evidence, grey). Each node shows its decision metric line and
  the triggering tool/resource/detection/incident detail.
- **Central `AGENTTRACE STORE` node** is gold-bordered and displays the
  persisted mission event count plus the **real M2 chain validation status**:
  `Chaîne M2 vérifiée ✓ · N` (green), `Chaîne M2 non vérifiée · N` (red),
  `Agent unique · sans délégation` (blue) or `Aucune chaîne M2 observée`
  (grey). The footer states explicitly that no hash chain is simulated and
  that per-agent counters cover events attached to that agent while the
  store totals every persisted mission event; `VERIFIED`/`tamper-evident`
  are never shown when the backend has no verified chain.
- **Numbered edges** (`1..N`) follow agent execution order and point to the
  store with an arrow and `N évt.` label; the legend explains the drill
  sequence (who acted when), events emitted into the store, border = status,
  and counters = events of this trace.

#### Data model kept for the trace graph

`dashboard/soc_model.py` still provides the NetworkX architecture model,
chronological timeline, agent inventory and forensic sections, and
`dashboard/panorama.py` builds the mission-scoped panorama data consumed by
the AGENT TRACE section and its detailed panorama. These builders no longer
own separate tabs; they only prepare and render truthful mission evidence for
the single page.

#### Validation criteria mapping

| Criterion | Where it is covered |
|---|---|
| 1. New mission appears automatically | Sidebar `mission_selector` auto-selects new mission IDs on live refresh; ÉVALUATIONS and PERFORMANCE recompute from `/monitoring/missions` |
| 2. Performance overview and key statistics reflect persisted missions | PERFORMANCE 30-day dual-axis chart and four cards computed from `/monitoring/missions` evidence |
| 3. Evaluation table filters, scoring and export work | `build_evaluation_rows` / `filter_evaluation_rows` / `build_evaluation_csv` with ÉVALUATIONS filter panel, toolbar, density, columns and `Voir` action |
| 4. Trace graph shows who acted, when and what was emitted | AGENT TRACE STORE graph in AGENT TRACE: chronological agent nodes, numbered execution-order edges, real M2 chain status, no simulated hash chain |
| 5. Mission pinned from the table | `Voir` links to `?mission=<id>&view=graph`, selecting the mission and reloading the single page on its AGENT TRACE section before the query string is cleared |
| 6. Empty or missing evidence | Explicit absence messages or an empty store graph, never an invented chain |

Tests: `backend/tests/test_soc_model.py` covers the data builders used by the
dashboard (timeline, agent inventory, forensic sections, explicit absences and
HTML escaping); `backend/tests/test_insights.py` covers evaluation scoring and
filters, CSV export, table HTML and escaping, 30-day performance overview,
chart/key-statistics HTML, and AGENT TRACE STORE statuses, edges, store
verification and escaping; `backend/tests/test_panorama.py` covers the
panorama data and HTML; `backend/tests/test_monitoring.py` covers the
monitoring API.

### Human validation at mission bootstrap

`POST /missions/bootstrap` requires the `X-Human-Approval-Token` header. The
M3 intent compiler validates the request before any token is issued:

- if the request compiles, the mission agent is created and a short-lived
  mission JWT is returned (`201`);
- if the request is ambiguous, uses a negated action or exceeds the declared
  scope, no agent or token is created. The endpoint returns `202` with
  `status: "REQUIRES_HUMAN_APPROVAL"`, an `approval_id` and the compiler
  `reasons`. A human reviewer then approves or rejects it:

      curl -s -X POST http://127.0.0.1:8000/approvals/<approval_id>/approve \
           -H "X-Human-Approval-Token: $HUMAN_APPROVAL_TOKEN" \
           -H "Content-Type: application/json" \
           -d '{"resolution_reason": "Request reviewed and validated"}'

  (use `/approvals/<approval_id>/reject` to refuse it), and retries the
  bootstrap with the same payload plus `"approval_id": "<approval_id>"`.
  The token is issued (`201`) only when the approval is `APPROVED` and its
  mission and request match; a pending approval returns `409`, a rejected or
  mismatched one returns `403`. The decision is never taken by the LLM.

Monitoring endpoints require the header `X-AgentTrace-Monitoring-Token`:

- `GET /monitoring/missions` - missions with persisted evidence, including aggregated `tool_events` (`tool`, `outcome`, `rule_id`) per mission from the decision journal
- `GET /monitoring/alerts` - persisted detections enriched with Sigma rules and OWASP/ATLAS mappings
- `GET /monitoring/rules` - loaded Sigma rule catalog with OWASP/ATLAS mappings
- `GET /monitoring/approvals` - human approval requests (PENDING / APPROVED / REJECTED)
- `GET /monitoring/stats` - outcome, type and severity statistics
- `GET /monitoring/forensics/{mission_id}` - full forensic report
- `GET /monitoring/forensics/{mission_id}/explanation` - advisory local-LLM explanation of the mission evidence (never persisted, never a decision)

The optional LLM features use a local Ollama instance. Configure it with
`AGENTTRACE_OLLAMA_URL` (default `http://172.29.32.1:11434`) and
`AGENTTRACE_OLLAMA_MODEL` (default `qwen2.5:1.5b`). When Ollama is unreachable,
the explanation endpoint returns `503` and the rest of the console keeps
working. In M3, `mode="llm"` only lets the model propose candidates from the
mission JWT; deterministic validation still enforces scope, resources and
actions (out-of-scope proposals are denied) and an unavailable or invalid
proposal becomes `REQUIRES_HUMAN_APPROVAL`.

## Run tests

    source .venv/bin/activate
    pytest -q

- `backend/tests/` - identity, tokens, delegation, token exchange, intent,
  approvals, missions, monitoring API, security, the panoramic scene
  builder/timeline (`backend/tests/test_panorama.py`) and the dashboard
  insights/evaluation/trace-graph builders (`backend/tests/test_insights.py`).
- `lab/tests/` - gateway, OPA parity, MCP server, attack scenarios, evaluation
  profiles, detection, audit, forensics, tracing and correlation.
- The B3 tests call the real OPA service (`OPA_URL`, default
  `http://127.0.0.1:8181`): start it with `docker compose up -d opa` first.
  `lab/tests/test_opa_parity.py` skips automatically when OPA is unreachable.
- `AGENTTRACE_OLLAMA_LIVE_TESTS=1 pytest -q backend/tests/test_intent_llm_live.py`
  exercises `mode="llm"` against the real local Ollama model (skipped by
  default).

## Security configuration

- Application settings come from environment variables / `.env`.
- Never commit the real `.env` file or expose secret keys.
- Monitoring routes require `AGENTTRACE_MONITORING_TOKEN` (constant-time
  comparison); the dashboard is read-only.
- Human approval routes require `HUMAN_APPROVAL_TOKEN`; mission tokens are
  short-lived JWTs bound to an agent and a mission.

## Repository layout

    backend/      FastAPI application: identity, delegation, token exchange,
                  intent, approvals, missions, monitoring, security
    lab/          M2-M6 laboratory: gateway + OPA policy, MCP tools,
                  cloud simulator, detection rules, observability, forensics,
                  scenarios, evaluation benchmarks, tests
    dashboard/    Streamlit SOC console (M6)
    artifacts/    EF-13 and EF-14 benchmark reports
    policies/     (reserved)
