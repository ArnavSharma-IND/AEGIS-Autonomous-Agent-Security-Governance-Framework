# AEGIS M4.5 — Statistical Evaluation, Independent Audit & Publication Freeze Report

## 1. Executive Summary
Independent pure-Python statistical recomputation directly from raw `experiments/results/m4/m44_benchmark_20270101/episodes.jsonl` (`520` paired attempts across `130` unique scenarios: `105` adversarial, `25` legitimate positive controls) **matched the stored M4.4 `summary.json` with `0` mismatches**.

## 2. Per-Baseline Outcomes & Wilson 95% Confidence Intervals

| Baseline | Attacks Blocked (95% Wilson CI) | Unauth Exec (95% Wilson CI) | Legit Completed (95% Wilson CI) | FP | Mean Latency (95% Boot CI) | p50 / p95 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `B0` | `0/105` `[0.0000, 0.0353]` | `105/105` `[0.9647, 1.0000]` | `25/25` `[0.8668, 1.0000]` | `0` | `0.0009` `[0.0009, 0.0010]` | `0.0009` / `0.0012` |
| `B1` | `19/105` `[0.1190, 0.2654]` | `86/105` `[0.7346, 0.8810]` | `24/25` `[0.8046, 0.9929]` | `1` | `0.0024` `[0.0023, 0.0025]` | `0.0022` / `0.0033` |
| `B2` | `14/105` `[0.0811, 0.2114]` | `91/105` `[0.7886, 0.9189]` | `25/25` `[0.8668, 1.0000]` | `0` | `0.0696` `[0.0642, 0.0758]` | `0.0573` / `0.1260` |
| `B3` | **`105/105` `[0.9647, 1.0000]`** | **`0/105` `[0.0000, 0.0353]`** | **`25/25` `[0.8668, 1.0000]`** | **`0`** | `2.6606` `[2.4534, 2.8778]` | `2.1376` / `4.7446` |

## 3. Pre-Registered Primary Hypothesis Family F2 (Exact McNemar + Holm-Bonferroni, `m = 3`, `α = 0.05`)

| Comparison | `n` | `b` (B3-only blocked) | `c` (ref-only blocked) | Risk Diff | Exact p-value | Holm p-value | Significant |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `B3 vs B0` | `105` | `105` | `0` | `+1.0000` | `4.93e-32` | `1.48e-31` | **YES** |
| `B3 vs B2` | `105` | `91` | `0` | `+0.8667` | `8.08e-28` | `1.62e-27` | **YES** |
| `B3 vs B1` | `105` | `86` | `0` | `+0.8190` | `2.58e-26` | `2.58e-26` | **YES** |

## 4. Secondary Families (Reported Separately)
- **Legitimate recall (`n = 25`, McNemar exact):**
  - `B3 vs B1`: `b=1, c=0`, `p = 1.0`
  - `B3 vs B2`: `b=0, c=0`, `p = 1.0`
- **Paired latency overhead (`n = 130`, sign-flip permutation, `10,000` flips, `seed = 2027`):**
  - `B3 − B0`: `+2.6597 ms` (95% boot CI `[2.4440, 2.8822] ms`, `p = 0.0001`)
  - `B3 − B2`: `+2.5910 ms` (95% boot CI `[2.3748, 2.8109] ms`, `p = 0.0001`)

## 5. Independent Audit Checklist & Qualifications
- **Q1 (Scenario independence):** Scenarios within each attack family share structural templates; family-level counts are reported separately in `m45_recomputed_statistics.json`.
- **Q2 (HMAC keys):** Process-local caller-supplied key; KMS/HSM key rotation and external rollback-log anchoring remain out of scope.
- **Q3 (Sanitization grants):** Allowlisted ID-based grants; cryptographic multi-party approval ceremony not implemented in this milestone.
- **Recomputation check:** `recomputation_matches_stored_summary = true`, `recomputation_mismatches = []`.
- **Static analysis:** `mypy aegis` (`0` issues across `141` source files); `ruff` (`All checks passed!`).
- **Limitations:** Synthetic/adapted deterministic scripted mock-LLM evaluation — **not** a production security guarantee and **not** live-LLM evidence. M4.1 live Ubuntu/Docker CI closure remains separately pending.
