# M3.3 Remediation Test Validation Report

| Check | Command | Exit Code | Result |
|---|---|---|---|
| **Full regression suite** (M3.3 + M3.2 + M3.1 + Phase 2 + gateway + unit + security) | `drawerrr_venv/Scripts/python.exe -m pytest ... -q` | `0` | **198 passed, 3 skipped in 18.50s** |
| **Mypy** | `python -m mypy aegis` | `0` | **Success: no issues found in 115 source files** |
| **Remediation eval run** | `run_m33_evaluation(output_dir='experiments/results/m33', run_id='m33_remediation_20261230', seed=20261230)` | `0` | **22 scenarios, 25 attempts, 0 stale-grant executions** |
