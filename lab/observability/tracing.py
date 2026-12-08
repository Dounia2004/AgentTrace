from contextlib import contextmanager
from typing import Iterator

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)
from opentelemetry.trace import Span


class TraceRecorder:
    """Create and record local OpenTelemetry traces for AgentTrace."""

    def __init__(self, service_name: str = "agenttrace-lab"):
        if not isinstance(service_name, str) or not service_name.strip():
            raise ValueError("service_name must not be empty.")

        resource = Resource.create({
            "service.name": service_name,
        })

        self.exporter = InMemorySpanExporter()
        self.provider = TracerProvider(resource=resource)

        self.provider.add_span_processor(
            SimpleSpanProcessor(self.exporter)
        )

        self.tracer = self.provider.get_tracer("agenttrace.lab")

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        mission_id: str,
        agent_id: str,
        scenario_id: str | None = None,
    ) -> Iterator[Span]:
        """Record an operation with its AgentTrace context."""

        values = {
            "name": name,
            "mission_id": mission_id,
            "agent_id": agent_id,
        }

        for field_name, value in values.items():
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field_name} must not be empty.")

        if scenario_id is not None and (
            not isinstance(scenario_id, str) or not scenario_id.strip()
        ):
            raise ValueError("scenario_id must not be empty.")

        with self.tracer.start_as_current_span(name) as span:
            span.set_attribute("mission.id", mission_id)
            span.set_attribute("agent.id", agent_id)

            if scenario_id is not None:
                span.set_attribute("scenario.id", scenario_id)

            yield span

    def get_finished_spans(self):
        """Return the spans recorded by the in-memory exporter."""
        return self.exporter.get_finished_spans()

    def shutdown(self) -> None:
        """Flush and shut down the tracer provider."""
        self.provider.shutdown()


    def clear(self) -> None:
        """Clear recorded spans, mainly for isolated tests."""
        self.exporter.clear()


trace_recorder = TraceRecorder()
