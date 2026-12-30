# M3.3 Final Test Validation Report

| Check | Command | Exit Code | Result |
|---|---|---|---|
| **Full regression suite** (M3.3 + M3.2 + M3.1 + Phase 2 + gateway + unit + security) | `drawerrr_venv/Scripts/python.exe -m pytest ... -q` | `0` | **200 passed, 3 skipped in 17.27s** |
| **Mypy** | `python -m mypy aegis` | `0` | **Success: no issues found in 115 source files** |
| **Fresh M3.3 eval run** | `run_m33_evaluation(output_dir='experiments/results/m33', run_id='m33_final_20261230', seed=20261230)` | `0` | **22 scenarios, 25 attempts, 0 stale-grant executions** |
