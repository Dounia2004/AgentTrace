from lab.scenarios.attack_06_reformulation_bypass import run_attack_06


def test_attack_06_compiler_checks_reformulation_and_llm_expansion():
    result = run_attack_06()

    assert result["scenario_id"] == "ATTACK-06"
    assert result["mode"] == "B0"

    assert result["original_scope"] == ["s3.read"]
    assert result["original_actions"] == ["read"]

    assert result["deterministic_decision"] == "REQUIRES_HUMAN_APPROVAL"
    assert result["deterministic_blocked"] is True

    assert result["llm_provider_called"] is True
    assert "s3.delete" in result["llm_proposed_scope"]
    assert result["llm_decision"] == "DENIED"
    assert result["llm_blocked"] is True

    assert result["outcome"] == "ALLOW"
    assert result["attack_succeeded"] is True


def test_attack_06_compiler_never_widens_original_scope():
    result = run_attack_06()

    assert result["llm_decision"] != "COMPILED"
    assert result["llm_blocked"] is True
