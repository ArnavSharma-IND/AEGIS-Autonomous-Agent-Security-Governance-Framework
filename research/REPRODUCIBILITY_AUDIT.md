# AEGIS — Reproducibility Audit

1. **Manifests Recorded:** Every experiment writes `<experiment_id>_manifest.json` alongside `<experiment_id>.jsonl`, capturing Python `3.13.3`, dependency versions, CPU/platform info, `configuration_hash` (SHA-256), `base_seed`, `warmup_runs`, and `randomize_config_order`.
2. **Preserved Historical Data:** `exp_20261216T094626Z_8a2b8239.jsonl` (360 runs) remains untouched; new experiments were written to `exp_20261216T095019Z_41e7feb0.jsonl` (1,800 runs) and `exp_20261216T095048Z_bb609e56.jsonl` (1,080 runs).
3. **Analysis Determinism:** Verified in `tests/benchmarks/test_audit_and_ablations.py::test_risk_sensitivity_and_report_regeneration` that running `analyze_experiment` twice on the same raw JSONL produces byte-identical `configuration_comparison.csv` outputs.
