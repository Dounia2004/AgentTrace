"""PostgreSQL persistence for AgentTrace forensic evidence."""

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any


SCHEMA_PATH = Path(__file__).with_name("schema.sql")


def _connection():
    """Open a PostgreSQL connection when persistence is configured."""
    host = os.getenv("POSTGRES_HOST")
    if not host:
        return None

    import psycopg

    return psycopg.connect(
        host=host,
        dbname=os.getenv("POSTGRES_DB", "agenttrace"),
        user=os.getenv("POSTGRES_USER", "agenttrace"),
        password=os.environ["POSTGRES_PASSWORD"],
        connect_timeout=3,
    )


def initialize_schema() -> bool:
    """Initialize evidence tables. Return False when PostgreSQL is disabled."""
    connection = _connection()
    if connection is None:
        return False

    with connection:
        connection.execute(SCHEMA_PATH.read_text(encoding="utf-8"))

    connection.close()
    return True


def _timestamp(value: Any) -> datetime | None:
    """Convert ISO timestamps or OpenTelemetry nanoseconds to datetime."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value
    if isinstance(value, (int, float)):
        from datetime import timezone
        return datetime.fromtimestamp(value / 1_000_000_000, tz=timezone.utc)
    if isinstance(value, str):
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    raise TypeError(f"Unsupported timestamp type: {type(value).__name__}")


def _persist_event(
    table: str,
    event_id: str,
    mission_id: str | None,
    timestamp: Any,
    payload: dict,
) -> None:
    """Persist a structured event in its dedicated evidence table."""
    connection = _connection()
    if connection is None:
        return

    from psycopg.types.json import Jsonb

    query = {
        "decision_log": """
            INSERT INTO decision_log
                (event_id, mission_id, timestamp, payload)
            VALUES (%s, %s, %s, %s)
            ON CONFLICT (event_id) DO NOTHING
        """,
        "detection_events": """
            INSERT INTO detection_events
                (event_id, mission_id, timestamp, payload)
            VALUES (%s, %s, %s, %s)
            ON CONFLICT (event_id) DO NOTHING
        """,
        "cloudtrail_events": """
            INSERT INTO cloudtrail_events
                (event_id, mission_id, timestamp, payload)
            VALUES (%s, %s, %s, %s)
            ON CONFLICT (event_id) DO NOTHING
        """,
    }.get(table)

    if query is None:
        connection.close()
        raise ValueError("Unsupported evidence table.")

    try:
        with connection:
            connection.execute(
                query,
                (
                    event_id,
                    mission_id,
                    _timestamp(timestamp),
                    Jsonb(payload),
                ),
            )
    finally:
        connection.close()


def persist_decision(decision: dict) -> None:
    _persist_event(
        "decision_log",
        decision["event_id"],
        decision.get("mission_id"),
        decision.get("timestamp"),
        decision,
    )


def persist_detection(event: dict) -> None:
    _persist_event(
        "detection_events",
        event["event_id"],
        event.get("mission_id"),
        event.get("timestamp"),
        event,
    )


def persist_cloudtrail(event: dict) -> None:
    context = (
        event.get("additionalEventData", {})
        .get("AgentTrace", {})
    )
    _persist_event(
        "cloudtrail_events",
        event["eventID"],
        context.get("missionId"),
        event.get("eventTime"),
        event,
    )


def persist_span(span: dict) -> None:
    """Persist a serialized OpenTelemetry span."""
    connection = _connection()
    if connection is None:
        return

    from psycopg.types.json import Jsonb

    try:
        with connection:
            connection.execute(
                """
                INSERT INTO otel_spans (
                    trace_id, span_id, parent_span_id,
                    mission_id, agent_id, start_time, end_time, payload
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (trace_id, span_id) DO NOTHING
                """,
                (
                    span["trace_id"],
                    span["span_id"],
                    span.get("parent_span_id"),
                    span.get("mission_id"),
                    span.get("agent_id"),
                    _timestamp(span.get("start_time")),
                    _timestamp(span.get("end_time")),
                    Jsonb(span),
                ),
            )
    finally:
        connection.close()


def load_mission_evidence(
    mission_id: str,
) -> dict[str, list[dict]] | None:
    """Load all persisted evidence belonging to one mission."""
    if not isinstance(mission_id, str) or not mission_id.strip():
        raise ValueError("mission_id must not be empty.")

    connection = _connection()
    if connection is None:
        return None

    result = {}
    tables = {
        "decisions": "decision_log",
        "detections": "detection_events",
        "cloudtrail_events": "cloudtrail_events",
        "spans": "otel_spans",
    }

    try:
        with connection:
            for key, table in tables.items():
                rows = connection.execute(
                    f"SELECT payload FROM {table} WHERE mission_id = %s",
                    (mission_id,),
                ).fetchall()
                result[key] = [
                    row[0] if isinstance(row[0], dict)
                    else json.loads(row[0])
                    for row in rows
                ]
    finally:
        connection.close()

    return result


def list_persisted_missions() -> list[dict] | None:
    """List missions represented in persisted forensic evidence."""
    connection = _connection()
    if connection is None:
        return None

    query = """
        WITH evidence AS (
            SELECT mission_id, 'spans' AS evidence_type,
                   start_time AS activity_at
            FROM otel_spans
            WHERE mission_id IS NOT NULL AND btrim(mission_id) <> ''

            UNION ALL

            SELECT mission_id, 'decisions', timestamp
            FROM decision_log
            WHERE mission_id IS NOT NULL AND btrim(mission_id) <> ''

            UNION ALL

            SELECT mission_id, 'detections', timestamp
            FROM detection_events
            WHERE mission_id IS NOT NULL AND btrim(mission_id) <> ''

            UNION ALL

            SELECT mission_id, 'cloudtrail_events', timestamp
            FROM cloudtrail_events
            WHERE mission_id IS NOT NULL AND btrim(mission_id) <> ''
        ),
        mission_stats AS (
            SELECT
                mission_id,
                COUNT(*) FILTER (
                    WHERE evidence_type = 'spans'
                ) AS spans,
                COUNT(*) FILTER (
                    WHERE evidence_type = 'decisions'
                ) AS decisions,
                COUNT(*) FILTER (
                    WHERE evidence_type = 'detections'
                ) AS detections,
                COUNT(*) FILTER (
                    WHERE evidence_type = 'cloudtrail_events'
                ) AS cloudtrail_events,
                MIN(activity_at) AS first_activity,
                MAX(activity_at) AS latest_activity
            FROM evidence
            GROUP BY mission_id
        )
        SELECT
            s.mission_id,
            s.spans,
            s.decisions,
            s.detections,
            s.cloudtrail_events,
            s.latest_activity,
            s.first_activity,
            (
                SELECT d.payload->>'mode'
                FROM decision_log d
                WHERE d.mission_id = s.mission_id
                ORDER BY d.timestamp DESC NULLS LAST, d.event_id DESC
                LIMIT 1
            ) AS mode,
            (
                SELECT o.payload->'attributes'->>'scenario.id'
                FROM otel_spans o
                WHERE o.mission_id = s.mission_id
                  AND NULLIF(o.payload->'attributes'->>'scenario.id', '') IS NOT NULL
                ORDER BY o.start_time ASC NULLS LAST
                LIMIT 1
            ) AS span_scenario,
            (
                SELECT c.payload->'additionalEventData'->'AgentTrace'->>'scenarioId'
                FROM cloudtrail_events c
                WHERE c.mission_id = s.mission_id
                  AND NULLIF(
                      c.payload->'additionalEventData'->'AgentTrace'->>'scenarioId',
                      ''
                  ) IS NOT NULL
                ORDER BY c.timestamp DESC NULLS LAST, c.event_id DESC
                LIMIT 1
            ) AS cloudtrail_scenario,
            (
                SELECT d.payload->>'outcome'
                FROM decision_log d
                WHERE d.mission_id = s.mission_id
                ORDER BY d.timestamp DESC NULLS LAST, d.event_id DESC
                LIMIT 1
            ) AS last_outcome,
            (
                SELECT c.payload->'additionalEventData'->'AgentTrace'->>'accessStatus'
                FROM cloudtrail_events c
                WHERE c.mission_id = s.mission_id
                ORDER BY c.timestamp DESC NULLS LAST, c.event_id DESC
                LIMIT 1
            ) AS last_access,
            (
                SELECT jsonb_agg(
                    jsonb_build_object(
                        'tool', d.payload->>'tool',
                        'outcome', d.payload->>'outcome',
                        'rule_id', d.payload->>'rule_id'
                    )
                    ORDER BY d.timestamp ASC NULLS LAST, d.event_id ASC
                )
                FROM decision_log d
                WHERE d.mission_id = s.mission_id
                  AND NULLIF(btrim(d.payload->>'tool'), '') IS NOT NULL
            ) AS tool_events
        FROM mission_stats s
        ORDER BY s.latest_activity DESC NULLS LAST, s.mission_id ASC
    """

    try:
        with connection:
            rows = connection.execute(query).fetchall()

        return [
            {
                "mission_id": row[0],
                "spans": row[1],
                "decisions": row[2],
                "detections": row[3],
                "cloudtrail_events": row[4],
                "latest_activity": row[5],
                "first_activity": row[6],
                "mode": row[7],
                "scenario_id": row[8] or row[9],
                "last_outcome": row[10],
                "last_access": row[11],
                "tool_events": list(row[12] or []),
            }
            for row in rows
        ]
    finally:
        connection.close()


def load_soc_overview() -> dict | None:
    """Return SOC-wide persisted evidence and access counters."""
    connection = _connection()
    if connection is None:
        return None

    query = """
        SELECT
            (SELECT COUNT(*) FROM otel_spans) AS spans,
            (SELECT COUNT(*) FROM decision_log) AS decisions,
            (SELECT COUNT(*) FROM detection_events) AS detections,
            (SELECT COUNT(*) FROM cloudtrail_events) AS cloudtrail_events,
            (SELECT COUNT(*) FROM decision_log
             WHERE payload->>'outcome' = 'DENY') AS blocked_decisions,
            (SELECT COUNT(*) FROM decision_log
             WHERE payload->>'outcome' = 'ALLOW') AS allowed_decisions,
            (SELECT COUNT(*) FROM decision_log
             WHERE payload->>'outcome' = 'REQUIRE_APPROVAL') AS approval_decisions,
            (SELECT COUNT(*) FROM cloudtrail_events
             WHERE payload->'additionalEventData'->'AgentTrace'->>'accessStatus' = 'FAILURE'
                OR payload->>'errorCode' IS NOT NULL) AS failed_accesses,
            (SELECT COUNT(*) FROM cloudtrail_events
             WHERE COALESCE(
                 payload->'additionalEventData'->'AgentTrace'->>'accessStatus',
                 CASE WHEN payload->>'errorCode' IS NULL THEN 'SUCCESS' ELSE 'FAILURE' END
             ) = 'SUCCESS') AS successful_accesses
    """

    try:
        with connection:
            row = connection.execute(query).fetchone()
        if row is None:
            return None
        return {
            "spans": row[0],
            "decisions": row[1],
            "detections": row[2],
            "cloudtrail_events": row[3],
            "blocked_decisions": row[4],
            "allowed_decisions": row[5],
            "approval_decisions": row[6],
            "failed_accesses": row[7],
            "successful_accesses": row[8],
        }
    finally:
        connection.close()


def load_recent_detections(
    *,
    limit: int = 100,
    offset: int = 0,
    mission_id: str | None = None,
    event_type: str | None = None,
    event_outcome: str | None = None,
) -> list[dict] | None:
    """Load recent persisted SOC detections with optional filters."""
    if not 1 <= limit <= 200:
        raise ValueError("limit must be between 1 and 200.")
    if offset < 0:
        raise ValueError("offset must not be negative.")

    connection = _connection()
    if connection is None:
        return None

    conditions = []
    parameters = []

    if mission_id:
        conditions.append("mission_id = %s")
        parameters.append(mission_id)

    if event_type:
        conditions.append("payload->>'event_type' = %s")
        parameters.append(event_type)

    if event_outcome:
        conditions.append("payload->>'event_outcome' = %s")
        parameters.append(event_outcome)

    where_clause = (
        "WHERE " + " AND ".join(conditions)
        if conditions else ""
    )

    try:
        with connection:
            rows = connection.execute(
                f"""
                SELECT payload
                FROM detection_events
                {where_clause}
                ORDER BY timestamp DESC NULLS LAST, event_id DESC
                LIMIT %s OFFSET %s
                """,
                (*parameters, limit, offset),
            ).fetchall()

            return [
                row[0] if isinstance(row[0], dict)
                else json.loads(row[0])
                for row in rows
            ]
    finally:
        connection.close()
