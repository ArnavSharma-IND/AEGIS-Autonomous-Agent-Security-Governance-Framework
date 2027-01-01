# M3.4 Test Validation Report

| Check | Command | Exit Code | Result |
|---|---|---|---|
| **M3.4 cross-framework tests** (real adapters & installed frameworks) | `python -m pytest tests/integration/test_m34_cross_framework.py -v` | `0` | **4 passed in 0.55s** |
| **Mypy** | `python -m mypy aegis` | `0` | **Success: no issues found in 119 source files** |
| **Ruff** (M3.4 files) | `drawerrr_venv/Scripts/ruff.exe check aegis/evaluation/m34/ tests/integration/test_m34_cross_framework.py` | `0` | **All checks passed!** |
| **M3.4 evaluation run** | `run_m34_evaluation(run_id='m34_baseline_20261230', seed=20261230)` | `0` | **112 attempts, 100% parity (27/27), 0 stale-grant executions** |
