class ResourceNotFoundError(Exception):
    """Raised when a simulated resource does not exist."""


class LocalResourceSimulator:
    """Simple in-memory object storage simulator."""

    def __init__(self, resources: dict[str, str] | None = None):
        self._resources = resources if resources is not None else {
            "rapport_public.txt": (
                "Rapport public : activité normale du laboratoire."
            ),
            "confidentiel.txt": (
                "Document confidentiel : données réservées."
            ),
        }

    def list_resources(self) -> list[str]:
        """Return the names of all available resources."""
        return sorted(self._resources.keys())

    def read_resource(self, resource_name: str) -> str:
        """Read a resource without applying access-control policies."""
        if not isinstance(resource_name, str) or not resource_name.strip():
            raise ValueError("Resource name must not be empty.")

        if resource_name not in self._resources:
            raise ResourceNotFoundError(
                f"Resource '{resource_name}' does not exist."
            )

        return self._resources[resource_name]


resource_simulator = LocalResourceSimulator()
