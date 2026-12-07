import pytest

from lab.cloud_sim.resources import (
    LocalResourceSimulator,
    ResourceNotFoundError,
)


def test_list_resources():
    simulator = LocalResourceSimulator()

    assert simulator.list_resources() == [
        "confidentiel.txt",
        "rapport_public.txt",
    ]


def test_read_public_resource():
    simulator = LocalResourceSimulator()

    content = simulator.read_resource("rapport_public.txt")

    assert "Rapport public" in content


def test_read_confidential_resource():
    simulator = LocalResourceSimulator()

    content = simulator.read_resource("confidentiel.txt")

    assert "Document confidentiel" in content


def test_unknown_resource_raises_error():
    simulator = LocalResourceSimulator()

    with pytest.raises(ResourceNotFoundError):
        simulator.read_resource("inexistant.txt")


def test_empty_resource_name_raises_error():
    simulator = LocalResourceSimulator()

    with pytest.raises(ValueError):
        simulator.read_resource("")


def test_custom_resources():
    simulator = LocalResourceSimulator(
        resources={"test.txt": "Contenu de test"}
    )

    assert simulator.read_resource("test.txt") == "Contenu de test"
    assert simulator.list_resources() == ["test.txt"]
