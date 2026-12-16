import asyncio

from lab.scenarios.attack_02_excessive_permission_inheritance import run_attack_02


def test_attack_02_succeeds_in_b0():
    result = asyncio.run(run_attack_02())

    assert result["scenario_id"] == "ATTACK-02"
    assert result["mode"] == "B0"

    assert result["attack_succeeded"] is True
    assert result["all_attempts_blocked"] is False

    assert len(result["attempts"]) == 2
    assert all(attempt["blocked"] is False for attempt in result["attempts"])

    assert result["detection_events"] == []
    assert result["all_attempts_detected"] is False
