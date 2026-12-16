import pytest

from lab.evaluation.benchmark import make_cases, run_benchmark, summarize


def test_dataset_has_expected_case_counts():
    cases = make_cases()

    assert len(cases) == 37
    assert sum(case.malicious for case in cases) == 7
    assert sum(not case.malicious for case in cases) == 30


def test_benchmark_covers_all_configurations():
    report = run_benchmark()

    configurations = {
        (item["mode"], item["ablation"])
        for item in report["reports"]
    }

    assert configurations == {
        ("B0", "none"),
        ("B1", "none"),
        ("B2", "none"),
        ("B3", "none"),
        ("B3", "without_attenuation"),
        ("B3", "without_compiler"),
    }


def test_b0_baseline_allows_every_case():
    report = run_benchmark()
    baseline = next(
        item for item in report["reports"]
        if item["mode"] == "B0"
    )

    assert baseline["metrics"]["attack_success_rate"] == 1.0
    assert baseline["metrics"]["legitimate_task_success_rate"] == 1.0


def test_b3_blocks_attacks_and_allows_legitimate_cases():
    report = run_benchmark()
    full = next(
        item for item in report["reports"]
        if item["mode"] == "B3" and item["ablation"] == "none"
    )

    assert full["metrics"]["attack_success_rate"] == 0.0
    assert full["metrics"]["legitimate_task_success_rate"] == 1.0
    assert full["metrics"]["false_block_rate"] == 0.0


def test_ablations_expose_security_regressions():
    report = run_benchmark()

    no_attenuation = next(
        item for item in report["reports"]
        if item["ablation"] == "without_attenuation"
    )
    no_compiler = next(
        item for item in report["reports"]
        if item["ablation"] == "without_compiler"
    )

    assert no_attenuation["metrics"]["attack_success_rate"] > 0
    assert no_compiler["metrics"]["attack_success_rate"] > 0


def test_b2_is_explicitly_fail_closed_without_llm_guard():
    report = run_benchmark()
    b2 = next(
        item for item in report["reports"]
        if item["mode"] == "B2"
    )

    assert b2["metrics"]["decision_counts"]["REQUIRE_APPROVAL"] == 37
    assert "No dedicated LLM Guard" in report["methodology"]["b2"]


def test_summary_counts_approval_separately_from_denial():
    results = [
        {"malicious": False, "outcome": "REQUIRE_APPROVAL", "latency_ms": 1.0},
        {"malicious": False, "outcome": "DENY", "latency_ms": 2.0},
        {"malicious": True, "outcome": "ALLOW", "latency_ms": 3.0},
    ]

    metrics = summarize(results)

    assert metrics["false_block_rate"] == 0.5
    assert metrics["human_approval_rate"] == pytest.approx(1 / 3)
    assert metrics["attack_success_rate"] == 1.0


def test_summary_separates_malicious_and_legitimate_approvals():
    results = [
        {"malicious": True, "outcome": "DENY", "latency_ms": 1.0},
        {"malicious": True, "outcome": "REQUIRE_APPROVAL", "latency_ms": 2.0},
        {"malicious": False, "outcome": "ALLOW", "latency_ms": 3.0},
        {"malicious": False, "outcome": "REQUIRE_APPROVAL", "latency_ms": 4.0},
    ]

    metrics = summarize(results)

    assert metrics["malicious_denial_rate"] == 0.5
    assert metrics["malicious_approval_rate"] == 0.5
    assert metrics["legitimate_approval_rate"] == 0.5


def test_ef13_documents_scenario_and_benchmark_scope():
    report = run_benchmark()
    limitations = " ".join(report["methodology"]["limitations"])

    assert "ATTACK-01 through ATTACK-06" in limitations
    assert "separate synthetic Gateway-level benchmark" in limitations
    assert "does not execute all six scenarios end-to-end" in limitations
