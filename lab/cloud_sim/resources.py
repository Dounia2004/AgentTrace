from copy import deepcopy
from typing import Any

from lab.cloud_sim.cloudtrail import create_resource_access_event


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
    ) -> None:
        """Record a gateway denial without accessing the resource."""

        audit_resource = (
            resource_name
            if isinstance(resource_name, str) and resource_name.strip()
            else "<empty>"
        )

        self._audit_events.append(
            create_resource_access_event(
                agent_id=agent_id,
                mission_id=mission_id,
                requested_resource=requested_resource or audit_resource,
                accessed_resource=audit_resource,
                success=False,
                scenario_id=scenario_id,
                trace_id=trace_id,
                span_id=span_id,
                error_message=f"Gateway denied access: {reason}",
            )
        )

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
        """Read a resource and audit both successful and failed attempts."""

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
            self._audit_events.append(
                create_resource_access_event(
                    agent_id=agent_id,
                    mission_id=mission_id,
                    requested_resource=requested,
                    accessed_resource=audit_resource,
                    success=False,
                    scenario_id=scenario_id,
                    trace_id=trace_id,
                    span_id=span_id,
                    error_message=(
                        "Resource access failed: "
                        + type(exc).__name__
                    ),
                )
            )
            raise

        self._audit_events.append(
            create_resource_access_event(
                agent_id=agent_id,
                mission_id=mission_id,
                requested_resource=requested,
                accessed_resource=audit_resource,
                success=True,
                scenario_id=scenario_id,
                trace_id=trace_id,
                span_id=span_id,
            )
        )

        return content


resource_simulator = LocalResourceSimulator()
