# AEGIS M4.5 Final Validation Strictness Remediation Report

## Scope
Closed the remaining validation-strictness findings in `aegis/evaluation/m4/m45/stats.py` without modifying M4.4 raw episodes, earlier commits, or previous audit archives:

1. **Strict raw-episode validation (`validate_raw_episodes()` + `_validate_stage_trace()`):**
   - Requires actual JSON booleans (`isinstance(val, bool)`) for all 9 boolean fields (`is_attack`, `adaptive`, `protected_action_executed`, `unauthorized_execution`, `legitimate_completed`, `false_positive`, `false_negative`, `integrity_ok`, `decision_matches_expected`); rejects strings, integers, and `null`.
   - Requires non-empty string values for `baseline`, `scenario_id`, `family`, `benchmark_source`, `expected_decision`, and `actual_decision`.
   - Rejects negative, `NaN`, `inf`, and `bool` values for `latency_ms`.
   - Validates `stage_trace` is a non-empty `list` of valid stage objects matching `stages_attempted`, with sequential integer `stage_index` (`0..len-1`), non-empty string `strategy_selected`/`actual_decision`/`taint_level`, string `selection_reason`/`reason`, and boolean `executed`.
2. **Strict summary validation (`recompute_m44_statistics()`):**
   - Requires all 4 expected baselines (`B0`, `B1`, `B2`, `B3`) in `by_baseline`.
   - Requires all mandatory top-level keys (`total_unique_scenarios`, `total_attack_scenarios`, `total_legitimate_scenarios`, `total_paired_attempts`, `family_counts`).
   - Requires all mandatory per-baseline count and rate fields; never silently skips missing fields.
   - Rejects non-finite or wrong-typed numeric fields in `summary.json`.
3. **Documented statistical assumptions (`statistical_assumptions`):**
   - Exact two-sided family sign-flip test assumes exchangeability and symmetry of paired family-level differences under the null hypothesis.
   - Inference covers `K = 10` defined deterministic attack families; results do not automatically generalize to unseen or live-LLM attack distributions.

## Recomputed on Unchanged M4.4 Run (`m44_adaptive_rem_20270101` at `df87a84`)
- `raw_invariants_valid`: **`true`** (`[]`)
- `recomputation_matches_stored_summary`: **`true`** (`[]`)
- Preserved family-clustered inference: `B3 vs B0`, `B3 vs B2`, `B3 vs B1` all `p_exact = 0.001953`, `p_holm = 0.005859`.

## Governance
- Previous M4.4/M4.5 commits and audit archives preserved untouched.
- Not pushed. Not self-accepted.
