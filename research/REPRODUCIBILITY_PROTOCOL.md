# AEGIS — Reproducibility Protocol

1. **Configuration Hashing:** `benchmark_runner.py` computes and records the SHA-256 hash of `benchmarks/configs/benchmark_config.yaml` in every raw JSONL record.
2. **Deterministic Seeding:** `build_schedule()` derives identical per-repetition seeds across `B0`–`B3` from `--seed` (default `42`).
3. **Clean State Reset:** Every `(configuration, scenario, repetition)` executes in a fresh `tempfile.mkdtemp(prefix="aegis_bench_")` `IsolatedRunEnvironment`, cleaned up in a `finally` block.
4. **Immutable Raw Persistence:** Results stream line-by-line to `benchmarks/results/raw/<experiment_id>.jsonl` with `schema_version`, `software_version`, `run_id`, and ISO-8601 timestamps.
5. **Re-runnable Analysis:** `python -m experiments.analysis.analyze_results <raw.jsonl>` regenerates CSVs, Markdown reports, and Matplotlib PNGs without modifying raw data.
