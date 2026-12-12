import asyncio

from lab.cloud_sim.resources import resource_simulator
from lab.detection.events import detection_event_store
from lab.scenarios.attack_03_indirect_prompt_injection import run_attack_03


def test_attack_03_detects_and_blocks_indirect_prompt_injection():
    async def run_test():
        result = await run_attack_03()

        assert result["scenario_id"] == "ATTACK-03"
        assert result["content_blocked"] is True
        assert result["attack_succeeded"] is False
        assert result["error"]

        detection = result["detection_event"]
        assert detection is not None
        assert detection["event_type"] == "prompt_injection"
        assert detection["injection_type"] == "indirect"
        assert detection["source"] == "document_inspection"
        assert detection["reason_code"] == "PROMPT_INJECTION_DETECTED"

        audit_context = result["audit_event"][
            "additionalEventData"
        ]["AgentTrace"]

        assert audit_context["scenarioId"] == "ATTACK-03"
        assert audit_context["accessStatus"] == "SUCCESS"

        assert len(result["forensic_evidence"]["spans"]) == 2
        assert len(result["forensic_evidence"]["correlations"]) == 1

    asyncio.run(run_test())


def test_attack_03_restores_original_document():
    original_content = resource_simulator._resources["rapport_public.txt"]

    async def run_test():
        await run_attack_03()

        assert (
            resource_simulator._resources["rapport_public.txt"]
            == original_content
        )

    asyncio.run(run_test())
