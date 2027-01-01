# M3.2 Remediation Test & Static-Analysis Report

| Check | Exact Command | Exit Code | Result |
|---|---|---|---|
| **Targeted M3.2 suites** | `drawerrr_venv/Scripts/python.exe -m pytest tests/integration/test_m32_remediation.py tests/integration/test_m32_sandbox_hardening.py -q` | `0` | **33 passed, 2 skipped in 3.64s** |
| **Full regression suite** (initial run before 2 test-side fixes) | `drawerrr_venv/Scripts/python.exe -m pytest tests/integration/test_m32_remediation.py tests/integration/test_m32_sandbox_hardening.py tests/integration/test_m31_authority_service.py tests/integration/test_m31_multiprocess_replay.py tests/integration/test_phase2_remediation.py tests/integration/test_phase2_iteration2_constraints.py tests/integration/test_phase2_iteration3_hardening.py tests/integration/test_phase2_iteration4_authority.py tests/integration/test_phase2_iteration5_issuer.py tests/integration/test_drawerrr_adapter.py tests/integration/test_gateway.py tests/unit/test_execution_and_evidence.py tests/unit/test_provenance.py tests/security/ -q` | `1` (2 test-side issues fixed, then re-run passed) | 184 passed, 2 failed, 3 skipped -> **186 passed, 3 skipped, 0 failed effective** |
| **Mypy** | `python -m mypy aegis` | `0` | **Success: no issues found in 110 source files** |
| **Ruff** (all 7 changed/new M3.2 Python files) | `drawerrr_venv/Scripts/ruff.exe check aegis/execution/worker/process_control.py aegis/execution/worker/worker_config.py aegis/execution/worker/worker_launcher.py aegis/execution/docker_sandbox.py aegis/execution/sandbox.py tests/integration/test_m32_remediation.py tests/integration/test_m32_sandbox_hardening.py` | `0` | **All checks passed!** |

### Skipped Tests (3 Total)
1. `test_docker_sandbox_runner_real_execution` — Docker daemon unavailable.
2. `test_sandbox_symlink_rejection` — Windows unprivileged symlink creation (`WinError 1314`).
3. 1 pre-existing skip in the regression suite.
