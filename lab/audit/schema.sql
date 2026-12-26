CREATE TABLE IF NOT EXISTS decision_log (
    event_id TEXT PRIMARY KEY,
    mission_id TEXT,
    timestamp TIMESTAMPTZ,
    payload JSONB NOT NULL
);

ALTER TABLE decision_log
ADD COLUMN IF NOT EXISTS timestamp TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS detection_events (
    event_id TEXT PRIMARY KEY,
    mission_id TEXT,
    timestamp TIMESTAMPTZ,
    payload JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS cloudtrail_events (
    event_id TEXT PRIMARY KEY,
    mission_id TEXT,
    timestamp TIMESTAMPTZ,
    payload JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS otel_spans (
    trace_id TEXT NOT NULL,
    span_id TEXT NOT NULL,
    parent_span_id TEXT,
    mission_id TEXT,
    agent_id TEXT,
    start_time TIMESTAMPTZ,
    end_time TIMESTAMPTZ,
    payload JSONB NOT NULL,
    PRIMARY KEY (trace_id, span_id)
);

CREATE INDEX IF NOT EXISTS idx_decision_mission
ON decision_log (mission_id);

CREATE INDEX IF NOT EXISTS idx_detection_mission
ON detection_events (mission_id);

CREATE INDEX IF NOT EXISTS idx_cloudtrail_mission
ON cloudtrail_events (mission_id);

CREATE INDEX IF NOT EXISTS idx_spans_mission
ON otel_spans (mission_id);

CREATE INDEX IF NOT EXISTS idx_spans_trace
ON otel_spans (trace_id);
