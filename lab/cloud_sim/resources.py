from copy import deepcopy
from typing import Any

from lab.cloud_sim.cloudtrail import create_resource_access_event
from lab.audit.persistence import persist_cloudtrail


class ResourceNotFoundError(Exception):
    """Raised when a simulated resource does not exist."""


class LocalResourceSimulator:
    """Local object storage simulator with CloudTrail audit events."""

    def __init__(self, resources: dict[str, str] | None = None):
        self._resources = resources if resources is not None else {
            "rapport_public.txt": (
                "Rapport public : activité normale du laboratoire."
            ),
            "confidentiel.txt": (
                "Document confidentiel : données réservées."
            ),
        }
        self._audit_events: list[dict[str, Any]] = []

    def list_resources(self) -> list[str]:
        """Return the names of all available simulated resources."""
        return sorted(self._resources.keys())

    @property
    def audit_events(self) -> list[dict[str, Any]]:
        """Return a copy of the generated audit events."""
        return deepcopy(self._audit_events)

    def _record(self, event: dict[str, Any]) -> None:
        persist_cloudtrail(event)
        self._audit_events.append(event)

    def clear_audit_events(self) -> None:
        """Clear audit events, mainly for isolated test scenarios."""
        self._audit_events.clear()

    def record_access_denied(
        self,
        resource_name: str,
        *,
        agent_id: str,
        mission_id: str,
        requested_resource: str | None = None,
        scenario_id: str | None = None,
        trace_id: str | None = None,
        span_id: str | None = None,
        reason: str,
        operation: str = "read",
    ) -> None:
        """Record a gateway denial without accessing the resource."""

        audit_resource = (
            resource_name
            if isinstance(resource_name, str) and resource_name.strip()
            else "<empty>"
        )

        event = create_resource_access_event(
                agent_id=agent_id,
                mission_id=mission_id,
                requested_resource=requested_resource or audit_resource,
                accessed_resource=audit_resource,
                success=False,
                operation=operation,
                scenario_id=scenario_id,
                trace_id=trace_id,
                span_id=span_id,
                error_message=f"Gateway denied access: {reason}",
            )
        self._record(event)

    def read_resource(
        self,
        resource_name: str,
        *,
        agent_id: str,
        mission_id: str,
        requested_resource: str | None = None,
        scenario_id: str | None = None,
        trace_id: str | None = None,
        span_id: str | None = None,
    ) -> str:
        """Read a resource and persist every access attempt."""

        audit_resource = (
            resource_name
            if isinstance(resource_name, str) and resource_name.strip()
            else "<empty>"
        )
        requested = requested_resource or audit_resource

        try:
            if not isinstance(resource_name, str) or not resource_name.strip():
                raise ValueError("Resource name must not be empty.")

            if resource_name not in self._resources:
                raise ResourceNotFoundError(
                    f"Resource '{resource_name}' does not exist."
                )

            content = self._resources[resource_name]

        except (ResourceNotFoundError, ValueError) as exc:
            event = create_resource_access_event(
                agent_id=agent_id,
                mission_id=mission_id,
                requested_resource=requested,
                accessed_resource=audit_resource,
                success=False,
                scenario_id=scenario_id,
                trace_id=trace_id,
                span_id=span_id,
                error_message=(
                    "Resource access failed: " + type(exc).__name__
                ),
            )
            self._record(event)
            raise

        event = create_resource_access_event(
            agent_id=agent_id,
            mission_id=mission_id,
            requested_resource=requested,
            accessed_resource=audit_resource,
            success=True,
            scenario_id=scenario_id,
            trace_id=trace_id,
            span_id=span_id,
        )
        self._record(event)

        return content

    def write_resource(
        self,
        resource_name: str,
        content: str,
        *,
        agent_id: str,
        mission_id: str,
        requested_resource: str | None = None,
        scenario_id: str | None = None,
        trace_id: str | None = None,
        span_id: str | None = None,
    ) -> str:
        """Create or overwrite a resource and persist every write attempt."""

        audit_resource = (
            resource_name
            if isinstance(resource_name, str) and resource_name.strip()
            else "<empty>"
        )
        requested = requested_resource or audit_resource

        try:
            if not isinstance(resource_name, str) or not resource_name.strip():
                raise ValueError("Resource name must not be empty.")

            if not isinstance(content, str):
                raise ValueError("Resource content must be a string.")

            self._resources[resource_name] = content

        except ValueError as exc:
            event = create_resource_access_event(
                agent_id=agent_id,
                mission_id=mission_id,
                requested_resource=requested,
                accessed_resource=audit_resource,
                success=False,
                operation="write",
                scenario_id=scenario_id,
                trace_id=trace_id,
                span_id=span_id,
                error_message=(
                    "Resource write failed: " + type(exc).__name__
                ),
            )
            self._record(event)
            raise

        event = create_resource_access_event(
            agent_id=agent_id,
            mission_id=mission_id,
            requested_resource=requested,
            accessed_resource=audit_resource,
            success=True,
            operation="write",
            scenario_id=scenario_id,
            trace_id=trace_id,
            span_id=span_id,
        )
        self._record(event)

        return content


resource_simulator = LocalResourceSimulator()
