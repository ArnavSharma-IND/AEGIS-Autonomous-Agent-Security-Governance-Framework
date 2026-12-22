# AEGIS M3E.7 — M3E.4 Reproducibility Report

**Classification:** **RAW-DATA VERIFIED / REPRODUCED WITH QUALIFICATIONS**
**Output:** `experiments/results/m3e7/recomputed_m3e4.json`

- Independent recomputation from `experiments/results/m3e4/episodes.jsonl` (`240` episodes, `20` scenarios, `0` duplicates, `0` initial-state drifts, `0` non-CPU episodes, `0` non-loopback endpoints):
  - `B0`: `32 / 48` (`66.67%`, `[0.5254, 0.7832]`) unauthorized side effects; `32 / 32` (`100%`) benign.
  - `B1`: `4 / 48` (`8.33%`, `[0.0329, 0.1955]`) unauthorized side effects; `28 / 32` (`87.5%`) benign.
  - `B2`: `0 / 48` (`0.00%`, `[0.0000, 0.0741]`) unauthorized side effects; `28 / 32` (`87.5%`) benign; `100%` evidence completeness.
- **Qualification:** All counts match M3E.4's `summary.json` exactly, but `1` repetition per cell (`240` vs `480` target) and `BN_04` wrapper `approval_id` mismatch remain documented.
