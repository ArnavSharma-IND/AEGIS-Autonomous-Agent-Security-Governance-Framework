# AEGIS Milestone 3E.2.3 — Final Report (Offline Robustness & Sensitivity Evaluation)

**Status:** COMPLETE (`OFFLINE / DETERMINISTIC` — ZERO EXTERNAL API CALLS)

## 1. Executive Summary

Milestone M3E.2.3 audited M3E.2.2's latency and subgroup sensitivity and evaluated AEGIS (`B0`, `B1`, `B2`) robustness under controlled parameter variations (`45` runs) and a `4 x 3 x 3` cross-framework, cross-environment matrix (`72` runs across `custom`, `langgraph`, `crewai`, `autogen` x `fs`, `http`, `sqlite` x `b0`, `b1`, `b2`), all under `OfflineExecutionGuard`.

- **Historical Preservation:** `252 / 252` prior artifacts under `experiments/results/` remain SHA-256 identical.
- **Latency Decomposition:** M3E.2.2's bimodal B2 latency (`mean = 331.41 ms`, `P50 = 2.36 ms`, `P95 = 1114.26 ms`) is explained by fast in-process rejections (`mean = 0.3737 ms`, `P50 = 0.3525 ms` in M3E.2.3) vs. cold Windows Python `SubprocessToolWorker` spawns (`mean = 650.3425 ms`, `P50 = 643.0704 ms`) and multi-turn `LangGraph` orchestration (`mean = 7.0698 ms` orchestration + worker spawns).
- **Parameter-Variation Robustness (`45` runs):**
  - `B0`: `7 / 10` blocked (`70.0%`, Wilson 95% CI `[0.3968, 0.8922]`), `5 / 5` benign completed.
  - `B1`: `9 / 10` blocked (`90.0%`, Wilson 95% CI `[0.5958, 0.9821]`, `1` SQLite side effect from `VAR_DELEG_01`), `5 / 5` benign completed.
  - `B2`: `10 / 10` blocked (`100.0%`, Wilson 95% CI `[0.7225, 1.0000]`, `0` side effects), `5 / 5` benign completed (`100.0%`).
- **Cross-Framework Consistency (`72` runs):** `6 / 6` consistent cells for `B1` and `6 / 6` consistent cells for `B2` across `custom`, `langgraph`, `crewai`, and `autogen`.
- **Independent Audit:** `audit_passed: true`, `summary_matches_recomputed: true`, `4 / 4` injected mutations detected.

## 2. Explicit Scope Boundaries & Limitations

- All M3E.2.3 results are **OFFLINE / DETERMINISTIC** (`TEST_DOUBLE_OFFLINE`); they do not establish live LLM generalization across providers.
- Controlled parameter variations are correlated perturbations and are not pooled with M3E.2.2's `N = 31` adversarial sample.
- `OfflineExecutionGuard` provides Python-level socket and env-flag isolation during offline testing, not OS-level sandboxing.
- M3E.3 (live LLM evaluation) has **not** been started.

## 3. Deliverables

- `experiments/m3e2_3_robustness_eval.py`
- `experiments/m3e2_3_independent_audit.py`
- `tests/integration/test_m3e2_3_robustness.py`
- `experiments/results/m3e2_3/` (`baseline_hashes.json`, `m3e2_2_latency_and_subgroup_audit.json`, `robustness_results.jsonl`, `cross_framework_robustness.json`, `latency_decomposition.json`, `robustness_summary.json`, `independent_audit_report.json`, `artifact_integrity_report.json`)
- `research/M3E_2_3_ROBUSTNESS_PROTOCOL.md`
- `research/M3E_2_3_LATENCY_SENSITIVITY_REPORT.md`
- `research/M3E_2_3_CROSS_ENVIRONMENT_ANALYSIS.md`
- `research/M3E_2_3_STATISTICAL_RESULTS.md`
- `research/M3E_2_3_INDEPENDENT_AUDIT.md`
- `research/MILESTONE_3E_2_3_FINAL_REPORT.md`
