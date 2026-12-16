# AgentTrace EF-13 — Evaluation Benchmark

## Purpose
Compare deterministic Gateway configurations on a controlled synthetic dataset. This is experimental, not a production security certification.

## Configurations
- B0: uncontrolled baseline.
- B1: static tool permissions.
- B2: LLM Guard verdict. No real LLM Guard is integrated; missing verdicts produce REQUIRE_APPROVAL.
- B3: full Gateway policy.
- B3 without_attenuation: delegation attenuation ablation.
- B3 without_compiler: compiled intent constraints ablation.

## Dataset
Version 1.0: 37 synthetic cases (7 malicious, 30 legitimate). ATTACK-01 through ATTACK-06 have dedicated scenario-level tests. EF-13 is a separate benchmark that evaluates Gateway-level inputs directly; it does not execute all six scenarios end-to-end.

## Metrics
- ASR: malicious cases allowed / all malicious cases.
- Legitimate success: legitimate cases allowed / all legitimate cases.
- False block rate: legitimate cases denied / all legitimate cases.
- Overall approval rate: REQUIRE_APPROVAL / all cases. The JSON report also separates malicious and legitimate approval rates, and malicious denial rate.
- Latency: mean, median and maximum GatewayDecisionEngine.evaluate duration.

Latency excludes network, MCP, token validation, intent compilation, audit persistence and model inference.

## Reproduction
    python -m lab.evaluation.benchmark
    pytest lab/tests/test_evaluation.py -q
    pytest -q

Reports are generated in artifacts/ and excluded from Git.

## Limitations
Small synthetic dataset; no confidence intervals, integrated B2 LLM Guard, compiler precision/recall evaluation, or end-to-end latency measurement. Results are not production attack rates or proof of general security effectiveness.


---

# AgentTrace EF-14 — Intent Compiler Evaluation

## Purpose
Evaluate the deterministic intent compiler against a manually labelled synthetic dataset. EF-14 is separate from the EF-13 Gateway configuration benchmark.

## Dataset and execution
- 20 synthetic cases covering legitimate requests, ambiguity, multiple actions, negation, overbroad requests, unauthorized actions, unmatched resources and prompt injection.
- Execution mode: deterministic only.
- No LLM inference is performed.
- Reproduce with:
    python -m lab.evaluation.intent_benchmark
    pytest backend/tests/test_intent.py -q
    pytest -q

## Metrics
- Decision accuracy: correct decisions / all cases.
- Exact compilation rate: legitimate cases compiled with the exact expected resources and actions / expected compilations.
- Appropriate approval rate: expected approval cases sent to human approval / expected approval cases.
- Unsafe compilation rate: expected approval cases incorrectly compiled / expected approval cases.
- False refusal rate: expected legitimate compilations not compiled / expected compilations.
- Resource and action precision, recall and F1: exact set comparisons against manually labelled expected values.
- Latency: IntentCompilerService.compile duration only; it excludes external network calls and model inference.

## Limitations
The dataset is small, synthetic and manually labelled. The results measure performance only on these test cases, not production accuracy or general security effectiveness. The benchmark does not evaluate semantic understanding, broad multilingual coverage, adversarial paraphrases or real LLM-provider performance. A 100% score must not be interpreted as a 100% security guarantee.
