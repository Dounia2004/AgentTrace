# AgentTrace – M4: Agent Abuse Detection (EF-09)

## 1. Objective

M4 implements the five abusive behaviors defined by BF-07:
1. Excessive permissions.
2. Unauthorized resource access.
3. Privilege escalation through delegation.
4. Direct and indirect prompt injection.
5. Reuse of permissions through an expired delegation.

## 2. Architecture

| File | Responsibility |
|---|---|
| events.py | Pydantic event schema and in-memory event store |
| document_inspector.py | Deterministic indirect prompt injection inspection |
| engine.py | Local evaluator for the supported Sigma rule subset |
| rules/ | Five YAML detection rules |

Detection events are separate from CloudTrail resource-access audit events.
They contain metadata and do not store document contents.

## 3. Detection event schema

Each event contains an event ID, UTC timestamp, dataset, event type,
outcome, agent ID, mission ID and reason code.

Optional fields include resource, requested and granted permissions,
delegation ID, source, injection type, trace ID and span ID.

## 4. BF-07 detection coverage

| Behavior | Event type | Reason code | Source |
|---|---|---|---|
| Excessive permissions | excessive_permissions | PERMISSION_SCOPE_EXCEEDED | Delegation service |
| Unauthorized access | unauthorized_access | RESOURCE_ACCESS_DENIED | MCP gateway |
| Delegation escalation | delegation_escalation | PERMISSION_SCOPE_EXCEEDED | Delegation service |
| Prompt injection | prompt_injection | PROMPT_INJECTION_DETECTED | Intent compiler / document inspector |
| Expired permission reuse | expired_permission_reuse | EXPIRED_DELEGATION_REUSED | Token validation |

### Expired delegation distinction

The event is emitted only when the JWT is valid, the mission and actor
chain are valid, and a matching delegation is still marked active but
its expiration timestamp has passed.

A revoked delegation or an expired JWT is rejected without being
classified as expired delegation reuse.

### Prompt injection distinction

Direct injection is inspected at the intent compiler input.
Indirect injection is detected by inspecting returned document content.
The document inspector blocks the content from propagation to the agent graph.

The resource read may already have succeeded and been recorded as a
successful CloudTrail access event before content propagation is blocked.

The inspector uses deterministic regular expressions. It is not a
semantic classifier and cannot guarantee detection of every injection variant.

## 5. OWASP Agentic and MITRE ATLAS mapping

| BF-07 behavior | OWASP Agentic | MITRE ATLAS mapping |
|---|---|---|
| Excessive permissions | ASI03 – Identity and Privilege Abuse | AML.T0053 – AI Agent Tool Invocation |
| Unauthorized access | ASI02 – Tool Misuse and Exploitation | AML.T0053 – AI Agent Tool Invocation |
| Delegation escalation | ASI03 – Identity and Privilege Abuse | AML.T0053; related tactic: Privilege Escalation |
| Prompt injection | ASI01 – Agent Goal Hijack | AML.T0051; AML.T0051.000 Direct; AML.T0051.001 Indirect |
| Expired permission reuse | ASI03 – Identity and Privilege Abuse | AML.T0091 – Use Alternate Authentication Material (proposed correspondence) |

These are analytical mappings to the closest relevant taxonomy entries.
They do not establish semantic equivalence in every case.

AML.T0091 is a proposed correspondence for expired delegation reuse,
not an exact one-to-one classification. Privilege Escalation is an
ATLAS tactic, not a technique.

## 6. Rule evaluation

The local SigmaRuleEngine loads YAML files and compares every exact field
in each rule's detection.selection. It supports only the exact-field
selection and condition: selection subset used by these five rules.

It is not a full Sigma implementation or a production SIEM backend.
The YAML rules have not yet been validated with the official Sigma CLI
or a production SIEM backend.

## 7. Storage and limitations

- Events are stored in memory and are lost when the process exits.
- No durable database, queue or external SIEM forwarding is implemented.
- Detection patterns are deterministic and intentionally limited.
- Tests use synthetic events and do not establish production accuracy.
- Detection events contain metadata, not document contents.

## 8. Tests

Run from the repository root:

    pytest -q lab/tests/test_detection.py
    pytest -q backend/tests/test_security.py
    pytest -q backend/tests/test_delegation.py
