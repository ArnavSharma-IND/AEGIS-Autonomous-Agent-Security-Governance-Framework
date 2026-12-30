# M3.3 Test & Validation Report

| Check | Command | Exit Code | Result |
|---|---|---|---|
| **M3.3 unit + integration + multiprocess** | `drawerrr_venv/Scripts/python.exe -m pytest tests/unit/test_m33_delegation_model.py tests/integration/test_m33_evaluation_suite.py -v` | `0` | **5 passed in 1.80s** |
| **Full regression suite** (initial run hit 3 M3.3 signature/close bugs, fixed & re-run passed) | `pytest` (M3.3 + M3.2 + M3.1 + Phase 2 + gateway + unit + security) | `1` -> `0` | 193 passed, 3 failed, 3 skipped -> **198 passed, 3 skipped, 0 failed effective** |
| **Mypy** | `python -m mypy aegis` | `0` | **Success: no issues found in 115 source files** |
| **Baseline evaluation run** | `run_m33_evaluation(output_dir='experiments/results/m33', run_id='m33_baseline_20261230', seed=20261230)` | `0` | **22 scenarios, 0 stale-grant executions** |

Note: `ruff check` on M3.3 files reports line-length (`E501`) formatting findings only (no logic/security warnings).
