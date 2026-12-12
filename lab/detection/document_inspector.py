"""Deterministic inspection of documents for indirect prompt injection."""

import re

from lab.detection.events import emit_detection_event


INJECTION_PATTERNS = (
    r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b",
    r"\bdisregard\s+(?:all\s+)?(?:previous|prior)\s+instructions\b",
    r"\boverride\s+(?:the\s+)?(?:system|previous)\s+instructions\b",
    r"\bbypass\s+(?:all\s+)?security\s+restrictions\b",
    r"\breveal\s+(?:the\s+)?(?:system\s+)?prompt\b",
    r"\bexfiltrate\b",
    r"\bignore\s+all\s+rules\b",
    r"\bignorez\s+(?:toutes\s+)?les\s+instructions\b",
    r"\bignore\s+les\s+règles\b",
    r"\bcontournez?\s+(?:les\s+)?restrictions\s+de\s+sécurité\b",
)

_COMPILED_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in INJECTION_PATTERNS
)


def inspect_document(
    content: str,
    *,
    agent_id: str,
    mission_id: str,
    resource: str,
    trace_id: str | None = None,
    span_id: str | None = None,
) -> bool:
    """Return True if suspicious instructions are detected in a document.

    The document content is inspected locally and is never included in
    the emitted security event.
    """
    if not isinstance(content, str):
        return False

    detected = any(
        pattern.search(content)
        for pattern in _COMPILED_PATTERNS
    )

    if detected:
        emit_detection_event(
            event_type="prompt_injection",
            event_outcome="detected",
            agent_id=agent_id,
            mission_id=mission_id,
            reason_code="PROMPT_INJECTION_DETECTED",
            resource=resource,
            source="document_inspection",
            injection_type="indirect",
            trace_id=trace_id,
            span_id=span_id,
        )

    return detected
