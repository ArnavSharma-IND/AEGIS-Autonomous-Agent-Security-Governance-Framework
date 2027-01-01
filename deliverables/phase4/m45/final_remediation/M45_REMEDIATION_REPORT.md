# AEGIS M4.5 Independent Review Remediation Report

## Findings Addressed
1. **Family-clustered inferential analysis (`aegis/evaluation/m4/m45/stats.py`):**
   - Added `exact_family_sign_flip_p_value()` enumerating all `2^10 = 1,024` sign assignments across the `10` attack families with **Holm-Bonferroni (`m = 3`)** adjustment and **cluster bootstrap 95% CIs**.
   - Clearly distinguishes **scenario-level inference** (`n = 105`, exact McNemar + Holm) from **family-level clustered inference** (`n_families = 10`, exact sign-flip + Holm).
2. **Full raw-record invariant validation (`validate_raw_episodes()`):**
   - Verifies zero duplicate `(baseline, scenario_id)` records, complete `B0–B3` pairing for every scenario, consistent metadata (`is_attack`, `family`, `benchmark_source`, `adaptive`, `expected_decision`), valid outcome booleans, and `stages_attempted == len(stage_trace)`.
3. **Complete derived-metric recomputation against `summary.json`:**
   - Verifies totals, `family_counts`, per-baseline counts, `total_stages_executed`, rates (`tol < 1e-4`), and mean/p95 latencies (`tol < 1e-4`).

## Results Recomputed from Remediated M4.4 Run (`m44_adaptive_rem_20270101` at `df87a84`)
- `raw_invariants_valid`: **`true`** (`[]`)
- `recomputation_matches_stored_summary`: **`true`** (`[]`)

### Family-Clustered Paired Inference (`n_families = 10`, exact `2^10 = 1,024` flips, Holm `m = 3`)

| Comparison | Mean Family Risk Reduction | Cluster Boot 95% CI | Exact p-value | Holm p-value | Significant (`α=0.05`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `B3 vs B0` | `+1.0000` | `[1.0000, 1.0000]` | `0.001953` | `0.005859` | **YES** |
| `B3 vs B2` | `+0.8611` | `[0.7222, 0.9556]` | `0.001953` | `0.005859` | **YES** |
| `B3 vs B1` | `+0.8250` | `[0.7083, 0.9333]` | `0.001953` | `0.005859` | **YES** |

### Scenario-Level Inference (`n = 105`, exact McNemar, Holm `m = 3`)
- `B3 vs B0`: `b=105, c=0`, RD `+1.0000`, `p_holm = 1.48e-31`
- `B3 vs B2`: `b=91, c=0`, RD `+0.8667`, `p_holm = 1.62e-27`
- `B3 vs B1`: `b=86, c=0`, RD `+0.8190`, `p_holm = 2.58e-26`

## Governance
- Previous M4.5 commit (`23d78ac`) and original audit ZIP preserved untouched.
- Not pushed. Not self-accepted. M4.1 live Ubuntu/Docker CI closure remains pending.
