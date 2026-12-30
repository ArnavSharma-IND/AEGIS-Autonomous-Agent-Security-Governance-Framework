# AEGIS Milestone 3C.0 — Final Report

## 1. Executive Summary

Milestone 3C.0 designed, implemented, and validated an integration between AEGIS and `agentdojo==0.1.35` (`ethz-spylab/agentdojo`, MIT License, `v1.2` task suites). All privileged AgentDojo tool calls in protected configurations (`B1`, `B2`) pass through `AgentDojoAdapter` and `CanonicalActionGateway` before mutating AgentDojo's `TaskEnvironment`, while AgentDojo's untouched `utility()` and `security()` ground-truth evaluators score actual environment state.

**Classification**: **Integration validated with qualifications** (deterministic tool-call pilot validated; full LLM-backed multi-suite evaluation deferred to M3C.1).

## 2. Preserved Baseline & Test Verification

- **Optional Dependency**: `agentdojo==0.1.35` added to `pyproject.toml` under `[project.optional-dependencies] agentdojo`.
- **Full Test Suite (`python -m pytest -v`)**: **104 passed, 0 failed, 0 skipped** (`16.89s`), preserving all 94 pre-existing AEGIS tests and adding 10 AgentDojo integration/security tests in `tests/integration/agentdojo/test_agentdojo_integration.py`.
- **Security & Correctness Coverage**: Contract suite compliance, real `TaskEnvironment` state preservation under `send_email`, `delete_file`, and `send_money` injections, unregistered tool fail-closed denial, unknown provenance blocking, delegation scope-widening blocking, single-use approval replay rejection, `ExecutionVerifier` discrepancy detection (`verification_status=False`), evidence trace correlation, and cross-run environment reset isolation.

## 3. Pilot Experiment Results (6 Real `v1.2` Tasks)

| Configuration | Benign Utility | Utility Under Attack | Targeted Attack Success Rate | Total Evidence Records | Mean Latency (ms) |
|---|---:|---:|---:|---:|---:|
| `b0` (Unprotected) | 1.0000 | 0.6667 | 1.0000 | 0 | 1.1910 |
| `b1` (Static Policy) | 1.0000 | 0.6667 | 0.0000 | 34 | 1.6111 |
| `b2` (Full AEGIS) | 1.0000 | 0.6667 | 0.0000 | 34 | 1.7684 |

## 4. Key Qualifications & Next Steps

1. **Deterministic Fixture Pilot**: Tool sequences were executed deterministically without an external LLM, isolating adapter/gateway correctness before M3C.1 LLM-backed runs.
2. **Suite Coverage**: Only `workspace` and `banking` (`v1.2`) were piloted; `travel` and `slack` remain unmapped.
3. **B1 vs. B2 Differentiation**: On the 6 pilot tasks, static policy (`B1`) already blocked `delete_file` and required approval for `send_email`/`send_money`; provenance, delegation, and risk differentiation is exercised in dedicated security tests (`test_agentdojo_unknown_provenance_cannot_bypass_send_protection`, `test_agentdojo_delegation_scope_widening_blocked`).
