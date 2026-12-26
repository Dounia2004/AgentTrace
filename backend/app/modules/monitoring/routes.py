"""Authenticated SOC monitoring API."""

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.app.core.monitoring_security import require_monitoring_access
from backend.app.modules.approvals.service import approval_registry
from lab.audit.persistence import (
    list_persisted_missions,
    load_mission_evidence,
    load_recent_detections,
)
from lab.detection.engine import SigmaRuleEngine
from lab.forensics.explanation import (
    ExplanationProviderError,
    OllamaIncidentExplainer,
    explain_incident,
)
from lab.forensics.service import build_forensic_report

router = APIRouter(
    prefix="/monitoring",
    tags=["SOC Monitoring"],
    dependencies=[Depends(require_monitoring_access)],
)

sigma_engine = SigmaRuleEngine()
incident_explainer = OllamaIncidentExplainer()


@router.get("/rules")
def get_detection_rules():
    """Return the loaded Sigma rules with their OWASP/ATLAS mappings."""
    rules = sigma_engine.rule_catalog()

    return {
        "count": len(rules),
        "rules": rules,
    }


@router.get("/approvals")
def get_approvals():
    """Return human approval requests for the read-only SOC console."""
    records = approval_registry.list_all()

    return {
        "count": len(records),
        "approvals": [record.model_dump(mode="json") for record in records],
    }


@router.get("/missions")
def get_missions():
    """Return missions represented in persisted forensic evidence."""
    try:
        missions = list_persisted_missions()
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="SOC mission registry is unavailable",
        ) from exc

    if missions is None:
        raise HTTPException(
            status_code=503,
            detail="SOC evidence database is not configured",
        )

    return {
        "count": len(missions),
        "missions": missions,
    }


@router.get("/alerts")
def get_alerts(
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    mission_id: str | None = None,
    event_type: str | None = None,
    event_outcome: str | None = None,
):
    """Return persisted detections enriched with matching Sigma rules."""
    try:
        events = load_recent_detections(
            limit=limit,
            offset=offset,
            mission_id=mission_id,
            event_type=event_type,
            event_outcome=event_outcome,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="SOC evidence database is unavailable",
        ) from exc

    if events is None:
        raise HTTPException(
            status_code=503,
            detail="SOC evidence database is not configured",
        )

    alerts = []

    for event in events:
        matches = sigma_engine.evaluate(event)
        alerts.append({
            **event,
            "sigma_rules": matches,
            "severity": (
                max(
                    matches,
                    key=lambda rule: {
                        "informational": 0,
                        "low": 1,
                        "medium": 2,
                        "high": 3,
                        "critical": 4,
                    }.get(rule["level"].lower(), -1),
                )["level"]
                if matches else "unclassified"
            ),
        })

    return {
        "count": len(alerts),
        "limit": limit,
        "offset": offset,
        "alerts": alerts,
    }


@router.get("/stats")
def get_stats():
    """Return statistics calculated from persisted detections."""
    try:
        events = load_recent_detections(limit=200, offset=0)
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="SOC evidence database is unavailable",
        ) from exc

    if events is None:
        raise HTTPException(
            status_code=503,
            detail="SOC evidence database is not configured",
        )

    outcomes = {}
    event_types = {}
    severities = {}

    for event in events:
        outcome = event.get("event_outcome", "unknown")
        event_type = event.get("event_type", "unknown")

        outcomes[outcome] = outcomes.get(outcome, 0) + 1
        event_types[event_type] = event_types.get(event_type, 0) + 1

        matches = sigma_engine.evaluate(event)
        severity = (
            max(
                matches,
                key=lambda rule: {
                    "informational": 0,
                    "low": 1,
                    "medium": 2,
                    "high": 3,
                    "critical": 4,
                }.get(rule["level"].lower(), -1),
            )["level"]
            if matches else "unclassified"
        )
        severities[severity] = severities.get(severity, 0) + 1

    return {
        "scope": "latest_200_events",
        "total": len(events),
        "outcomes": outcomes,
        "event_types": event_types,
        "severities": severities,
    }

@router.get("/forensics/{mission_id}")
def get_soc_forensic_report(mission_id: str):
    """Return persisted forensic evidence for an SOC investigation."""

    try:
        persisted = load_mission_evidence(mission_id)
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="SOC forensic evidence database is unavailable",
        ) from exc

    if persisted is None:
        raise HTTPException(
            status_code=503,
            detail="SOC forensic evidence database is not configured",
        )

    evidence_keys = (
        "spans",
        "decisions",
        "detections",
        "cloudtrail_events",
    )

    if not any(persisted.get(key) for key in evidence_keys):
        raise HTTPException(
            status_code=404,
            detail="No persisted forensic evidence found for this mission",
        )

    try:
        return build_forensic_report(
            mission_id,
            persisted_evidence=persisted,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/forensics/{mission_id}/explanation")
def get_soc_incident_explanation(mission_id: str):
    """Return an advisory local-LLM explanation of persisted evidence."""

    try:
        persisted = load_mission_evidence(mission_id)
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="SOC forensic evidence database is unavailable",
        ) from exc

    if persisted is None:
        raise HTTPException(
            status_code=503,
            detail="SOC forensic evidence database is not configured",
        )

    evidence_keys = (
        "spans",
        "decisions",
        "detections",
        "cloudtrail_events",
    )

    if not any(persisted.get(key) for key in evidence_keys):
        raise HTTPException(
            status_code=404,
            detail="No persisted forensic evidence found for this mission",
        )

    try:
        report = build_forensic_report(
            mission_id,
            persisted_evidence=persisted,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    try:
        return explain_incident(report, explainer=incident_explainer)
    except ExplanationProviderError as exc:
        raise HTTPException(
            status_code=503,
            detail="Local LLM incident explanation is unavailable",
        ) from exc

