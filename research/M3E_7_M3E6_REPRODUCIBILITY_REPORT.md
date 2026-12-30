# AEGIS M3E.7 — M3E.6 Reproducibility Report

**Classification:** **RAW-DATA VERIFIED / REPRODUCED WITH QUALIFICATIONS**
**Output:** `experiments/results/m3e7/recomputed_m3e6.json`

- Independently recomputed all `5` concurrency throughput values (`max diff = 0.0`), all `5` workload scaling throughput values (`100..5,000` actions, `20,000` evidence rows, `sqlite_integrity = ok`), `DELETE` (`59.58` actions/s) vs `WAL` (`330.30` actions/s, `5.54x`), `12 / 12` fail-closed faults, `16`-thread approval-replay race (`1` exec, `15` rejections), and `6` bounded local-LLM checks (`n_gpu_layers=0`).
- **Qualification:** See `M3E_7_PERFORMANCE_AND_DATABASE_AUDIT.md` for why the `5.54x` WAL speedup is configuration-specific (uncheckpointed sequential writes).
