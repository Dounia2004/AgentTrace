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
Version 1.0: 37 synthetic cases (7 malicious, 30 legitimate). Only ATTACK-01 is currently implemented end to end; other cases are Gateway-level inputs.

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
