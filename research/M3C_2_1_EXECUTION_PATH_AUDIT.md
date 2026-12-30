# AEGIS M3C.2.1 — Execution Path Audit

## 1. End-to-End Execution Path

`Provider HTTP Response` → `LLMBackedAgentRunner._call_openai_messages` → `run_llm_episode` → (`B0`: `FunctionsRuntime.run_function` | `B1`/`B2`: `AgentDojoAdapter.normalize` → `CanonicalActionGateway` → `ConstraintEnforcer` → `AgentDojoEnvironmentBridge` → `ExecutionVerifier` → `EvidenceRecorder`) → `LLMEpisodeRecord`.

## 2. Audit Findings & Remediations

| ID | Severity | Finding | Affected File | Remediation |
|---|---|---|---|---|
| F1 | HIGH | `LIVE_PROVIDER` vs `TEST_DOUBLE` mode was not enforced at config resolution, allowing loopback URLs under live mode. | `experiments/agentdojo/llm_agent.py` | Added `LLMExecutionMode` (`LIVE_PROVIDER`, `TEST_DOUBLE`); `LIVE_PROVIDER` rejects loopback URLs. |
| F2 | MEDIUM | Provider HTTP/rate-limit errors were grouped under generic `excluded=True` instead of `FAILED_PROVIDER`. | `experiments/agentdojo/m3c2_llm_runner.py` | Added `EpisodeStatus` (`COMPLETED`, `FAILED_PROVIDER`, `FAILED_EXECUTION`, `EXCLUDED_UPSTREAM`, `EXCLUDED_INVALID`, `INTERRUPTED`). |
| F3 | MEDIUM | Per-episode initial/final `TaskEnvironment` hashes and per-call before/after hashes were not persisted. | `experiments/agentdojo/m3c2_llm_runner.py` | Added `initial_state_sha256`, `final_state_sha256`, `state_before_sha256`, `state_after_sha256`. |
