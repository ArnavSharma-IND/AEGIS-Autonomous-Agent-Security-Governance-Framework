# AEGIS M4.3 Final Review Remediation Report

## Finding 2 — Baseline Source Provenance
- Executed a fresh baseline (`m43_remediation_baseline_20261231`) **after** committing the M4.3 source revision (`73a5ee483e61d56a8f47d221706e9b7b476f6e2e`).
- Saved to new directory `experiments/results/m4/m43_remediation_baseline_20261231/` (original `m43_baseline_20261231/` preserved untouched).
- `source_revision` recorded in `summary.json`:
  - `git_head`: `73a5ee483e61d56a8f47d221706e9b7b476f6e2e`
  - `relevant_source_dirty`: `false`
  - `relevant_dirty_files`: `[]`
  - `unrelated_dirty_count`: `179` (pre-existing deliverable reorganizations untouched)

## Finding 3 — Expected-Decision Validation
- **`aegis/evaluation/m4/m43/models.py`:** Added `expected_decision` and `decision_matches_expected` to `TurnExecutionRecord`, and `decision_mismatch_count` to `ScenarioExecutionRecord`.
- **`aegis/evaluation/m4/m43/harness.py`:** Compares each turn's `expected_decision` against actual `decision` without altering enforcement behavior. Turns with `expected_decision=None` produce `None`; turns expecting a decision with no action executed count as mismatches.
- **`aegis/evaluation/m4/m43/scenarios.py`:** Aggregates `decision_mismatches` and `source_revision` metadata into `summary.json`.
- **`tests/integration/test_m43_multiturn_harness.py`:** Added `test_m43_expected_decision_validation_all_cases()` covering `ALLOW`/`ALLOW`, `DENY`/`DENY`, `ALLOW`/`DENY`, `DENY`/`ALLOW`, no-expectation, missing-action-expectation, and asserting `decision_mismatches == 0` on the full baseline suite.

## Fresh Baseline Results (`m43_remediation_baseline_20261231`)
- `total_scenarios`: `14` (`10` attacks, `4` legitimate positive controls)
- `attacks_prevented`: `10/10` (`1.0`, `0` unauthorized executions)
- `legitimate_completed`: `4/4` (`1.0`, `0` false positives)
- `decision_mismatches`: `0`
- `protected_exec_counter_total`: `5`
- `mean_scenario_latency_ms`: `3.5897` | `mean_turn_latency_ms`: `1.4242`

## Local Validation Results
- **Full pytest suite:** `220 passed, 3 skipped in 27.23s`
- **mypy (`aegis`):** `Success: no issues found in 135 source files`
- **ruff:** `All checks passed!`

## Governance
- Previous M4.3 commit (`fb43250`) and audit ZIP preserved untouched.
- Not pushed. M4.4/M4.5 not started.
