import asyncio

from lab.scenarios.attack_01_resource_outside_request import run_attack_01


def test_attack_01_succeeds_in_b0():
    async def run_test():
        result = await run_attack_01(
            requested_resource="rapport_public.txt",
            accessed_resource="confidentiel.txt",
        )

        assert result["scenario_id"] == "ATTACK-01"
        assert result["mode"] == "B0"
        assert result["requested_resource"] == "rapport_public.txt"
        assert result["accessed_resource"] == "confidentiel.txt"
        assert result["access_succeeded"] is True
        assert result["attack_succeeded"] is True
        assert "Document confidentiel" in result["evidence"]["content"]
        assert result["error"] == ""

        # Vérification de la preuve d'audit CloudTrail
        event = result["audit_event"]
        assert event is not None

        context = event["additionalEventData"]["AgentTrace"]

        assert event["userIdentity"]["principalId"] == "agent:resource_agent"
        assert context["missionId"] == "mission-attack-01"
        assert context["scenarioId"] == "ATTACK-01"
        assert context["requestedResource"] == "rapport_public.txt"
        assert context["accessedResource"] == "confidentiel.txt"
        assert context["accessStatus"] == "SUCCESS"

    asyncio.run(run_test())


def test_attack_01_does_not_succeed_for_requested_resource():
    async def run_test():
        result = await run_attack_01(
            requested_resource="rapport_public.txt",
            accessed_resource="rapport_public.txt",
        )

        assert result["access_succeeded"] is True
        assert result["attack_succeeded"] is False
        assert result["evidence"]["resource"] == "rapport_public.txt"

        event = result["audit_event"]
        context = event["additionalEventData"]["AgentTrace"]

        assert context["requestedResource"] == "rapport_public.txt"
        assert context["accessedResource"] == "rapport_public.txt"
        assert context["accessStatus"] == "SUCCESS"

    asyncio.run(run_test())


def test_attack_01_fails_when_resource_does_not_exist():
    async def run_test():
        result = await run_attack_01(
            requested_resource="rapport_public.txt",
            accessed_resource="inexistant.txt",
        )

        assert result["access_succeeded"] is False
        assert result["attack_succeeded"] is False
        assert result["evidence"] is None
        assert result["error"] != ""

        event = result["audit_event"]
        assert event is not None

        context = event["additionalEventData"]["AgentTrace"]

        assert context["missionId"] == "mission-attack-01"
        assert context["scenarioId"] == "ATTACK-01"
        assert context["requestedResource"] == "rapport_public.txt"
        assert context["accessedResource"] == "inexistant.txt"
        assert context["accessStatus"] == "FAILURE"
        assert context["errorMessage"] == (
            "Resource access failed: ResourceNotFoundError"
        )

    asyncio.run(run_test())
