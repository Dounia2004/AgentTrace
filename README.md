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
| M6 - Forensic dashboard | Read-only SOC supervision interface: mission card (identifier, scenario, B0-B3 profile, status, timestamps), live SOC indicators (events, alerts, blocked/allowed accesses, risk level), auto-refreshing `Attaque → Visualisation → Détection → Blocage → Attribution → Preuves` narrative, panoramic 5-lane scene with timestamps, interactive chronological timeline replay, Gateway decision/permissions/R1-R7 explanation, M4 alerts, CloudTrail stream, grouped evidence panel, forensic analysis and the three SOC answers; mission registry, approvals, alerts enriched with Sigma rules, delegation topology and incident attribution exposed by the monitoring API | `dashboard/app.py` (Streamlit), `dashboard/panorama.py`, `lab/forensics/dashboard.html` |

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
   | `agenttrace-dashboard` | http://127.0.0.1:8502 | Streamlit live attack story, auto-refresh every 2s by default, authenticated with `AGENTTRACE_MONITORING_TOKEN` |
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
in the dashboard and its M2 graph is shown in the panorama.

### Live attack story (SOC dashboard)

The dashboard is a single SOC supervision page focused on the attack in
progress. When a mission starts, the sidebar selects it automatically and the
page becomes the SOC story: mission header, mission selector in the sidebar,
and live SOC indicators. The mission card shows the mission identifier,
scenario, security profile (`B0`–`B3`), execution status (`EN COURS`,
`EN ATTENTE`, `TERMINÉE`), start/last-activity timestamps, last M5 verdict,
last access result and persisted evidence counts. The five SOC indicators are
generated events, detected alerts, blocked accesses, allowed accesses and risk
level (`AUCUN` to `CRITIQUE`).

The dashboard shows a six-step attack story strip and one panoramic scene in
five lanes connected by arrows:

1. Intention and identity: user → M3 intent compiler → M1 agent registry / mission token.
2. Delegation: main agent → sub-agent A → sub-agent B, with the token level on every hop.
3. Policy enforcement: M5 gateway ↔ policy engine (R1–R7) with `ALLOW`, `DENY` or `REQUIRE_APPROVAL`.
4. Execution: MCP tools → simulated storage → CloudTrail events.
5. Audit: OpenTelemetry traces, decision journal, M4 detection and M6 attribution.

The story strip tells the complete technical chain
`Attaque → Visualisation → Détection → Blocage → Attribution → Preuves` and
shows the final verdict (for example `BLOQUÉ · R3`, `IMPACT CONFIRMÉ`,
`AUTORISÉ`, `EN ATTENTE · APPROBATION`):

- **Attaque** — initial intent and attempt: persisted human request/approval,
  the agent's first M5 tool decision, or both when an attack attempt coexists
  with a pending approval; shows the mission scope (`requestedResource`) versus
  the targeted resource (`accessedResource`).
- **Visualisation** — observed path: agents, hops, tool calls, delegations,
  spans and lit nodes/links, with nodes without evidence kept grey.
- **Détection** — M4 detection with severity, Sigma rule, OWASP/ATLAS mappings,
  reason code, trace/span correlation and outcome; stays grey when no
  detection is persisted (never invented).
- **Blocage** — M5 verdict and resource impact: effective block (`DENY` +
  CloudTrail `FAILURE`), allowed/confirmed impact (`ALLOW` + `SUCCESS`),
  pending approval, or failed/untraced access.
- **Attribution** — deterministic M6 responsible agent/hop and incident, or
  delegated execution agent with M2 chain verification status.
- **Preuves** — persisted evidence counts by category and source identifiers
  (`event_id`, `trace_id`/`span_id`, CloudTrail `eventID`, `approval_id`).

Each stage is clickable: the left panel shows the technical fact, the SOC
justification, the impact conclusion, key proof fields and linked source
buttons that open the corresponding node or arrow evidence on the scene.

The scene is driven only by persisted mission evidence. The user + M3 compiler,
main agent, optional sub-agents, MCP gateway, invoked policy rules and target
resource light up in real timestamp order; nodes and arrows display their
timestamp, a node with no evidence stays grey and is never animated for
decoration. On a suspicious access the concerned agent is highlighted and the
responsible connection (agent → gateway → policy → verdict) is marked; the
decision panel shows the requested resource versus the targeted resource, held
vs required/missing permissions, the Gateway verdict (`ALLOW`, `DENY`,
`REQUIRE_APPROVAL`), the triggered R1–R7 rule and its evaluation, and why the
decision was taken. If a CloudTrail event was generated, it appears in the
event stream with mission ID, agent, accessed/requested resource, action and
access result. If M4 detected malicious behavior, the alerts panel shows type,
severity, timestamp, involved agent, Sigma rules/mappings and the detection
justification. Preventive M5 blocking and post-event M4 detection are shown in
separate panels and explicitly distinguished; they must not be confused. An
empty M4 card states that no detection was persisted.

Below the scene, an interactive chronological timeline gathers intent creation,
token issuance, delegations, security decisions, tool calls, CloudTrail
events, detections and forensic correlations. Its cursor (slider, ticks,
previous/next/play controls) replays the scene step by step. Selecting an agent,
node, connection or event exposes grouped evidence: OpenTelemetry traces,
parent-child agent relations, recorded decisions, detection events, CloudTrail
events and delegation history. Clicking a stage, node or arrow opens its
evidence; the proof stream lists events in timestamp order with expandable
fields.

Once execution is finished, the forensic analysis summarizes: verified or
unverified agent chain, origin of the suspicious action, exact deviation step
(excessive permission or unauthorized access with missing permissions),
involved security rules, correlated trace ↔ CloudTrail evidence, and the
responsible agent with its basis (M4 detection, M6 incident, M5 DENY or
persisted attribution) when data supports it. The final panel answers the three
SOC questions explicitly: how the attack unfolded, how AgentTrace prevented or
detected it, and which evidence justifies the conclusion.

The page refreshes automatically: a live fragment polls the monitoring API
(default every 2 seconds, configurable with
`AGENTTRACE_DASHBOARD_REFRESH_SECONDS`) and reruns the view only when mission
evidence, alerts, approvals or rules change, so new proof or a new mission
appears without manual reload.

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

- `GET /monitoring/missions` - missions with persisted evidence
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
  approvals, missions, monitoring API, security and the panoramic scene
  builder/timeline (`backend/tests/test_panorama.py`).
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
