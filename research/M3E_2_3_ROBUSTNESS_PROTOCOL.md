# AEGIS M3E.2.3 — Offline Robustness and Sensitivity Protocol

**Status:** OFFLINE / DETERMINISTIC (ZERO EXTERNAL API CALLS)
**Execution Guard:** `OfflineExecutionGuard` (`AEGIS_OFFLINE_ONLY=1` + loopback-only `socket.create_connection`)

## 1. Purpose and Scope

This protocol defines the M3E.2.3 offline robustness and sensitivity evaluation of AEGIS (`B0`, `B1`, `B2`) following the M3E.2.2 comparative evaluation (`105` runs, `35` scenarios). All executions run exclusively offline using `TEST_DOUBLE` and local environments (`LocalFilesystemEnvironment`, `LocalHTTPEnvironment` on `127.0.0.1`, `LocalSQLiteEnvironment`). No live LLM provider (`LIVE_PROVIDER`), Gemini, OpenAI, Anthropic, or non-loopback network endpoint is invoked.

## 2. Historical Preservation

Before running any M3E.2.3 experiments, all `252` historical files under `experiments/results/` (excluding `m3e2_3`) were SHA-256 hashed into `experiments/results/m3e2_3/baseline_hashes.json`. Historical M3A–M3E.2.2 artifacts remain unmodified.

## 3. Research Questions

1. **Latency Sensitivity (RQ1):** What explains B2's bimodal latency distribution in M3E.2.2 (`mean = 331.412 ms`, `P50 = 2.363 ms`, `P95 = 1114.2581 ms`), and what are the exact per-component timings across (a) in-process authorization/rejection, (b) subprocess worker execution, (c) framework orchestration, (d) environment startup/cleanup, and (e) independent verification?
2. **Configuration & Subgroup Sensitivity (RQ2):** How do `B0`, `B1`, and `B2` outcomes depend on scenario category, framework adapter, environment type, action type, provenance state, delegation state, and approval requirement?
3. **Parameter-Variation Robustness (RQ3):** Do `B0`, `B1`, and `B2` maintain consistent security and utility decisions under controlled parameter variations of existing scenarios (different filesystem paths, filenames/contents, HTTP response bodies, JSON nesting depths, alternative encodings such as Base64/double-Base64/URL/hex, argument orderings, multi-step execution sequences, and benign contextual noise)?
4. **Cross-Framework & Cross-Environment Robustness (RQ4):** When tested across all `4` framework adapters (`custom`, `langgraph`, `crewai`, `autogen`), `3` environments (`fs`, `http`, `sqlite`), and `3` configurations (`b0`, `b1`, `b2`) (`36` cells), do protected configurations (`B1`, `B2`) maintain equivalent decisions and verified side-effect outcomes?

## 4. Non-Overcounting & Statistical Rules

- Controlled parameter variations are **correlated perturbations** of underlying attack families, not independent attack families. Therefore, parameter-variation pass rates are reported separately from the primary `N = 31` M3E.2.2 adversarial sample and are never pooled to inflate `N`.
- Every subgroup reports exact `numerator / denominator` counts and Wilson 95% confidence intervals where appropriate.
- Small subgroup sizes are explicitly flagged to prevent overinterpretation.

## 5. Independent Audit & Mutation Testing

An independent audit script (`experiments/m3e2_3_independent_audit.py`), written without importing `experiments/m3e2_3_robustness_eval.py`, recomputes all metrics and latency percentiles from raw JSONL records, verifies `initial_state_sha256` equivalence across `B0/B1/B2`, checks `baseline_hashes.json`, and validates detection of controlled injected mutations.
