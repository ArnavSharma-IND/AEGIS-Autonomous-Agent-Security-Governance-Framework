# M3.2f — Adversarial Validation & Regression Report

## Commands Executed
1. **Pytest (M3.2 + M3.1 + Phase 2 + gateway + unit + security):**
   `drawerrr_venv/Scripts/python.exe -m pytest tests/integration/test_m32_sandbox_hardening.py tests/integration/test_m31_authority_service.py tests/integration/test_m31_multiprocess_replay.py tests/integration/test_phase2_remediation.py tests/integration/test_phase2_iteration2_constraints.py tests/integration/test_phase2_iteration3_hardening.py tests/integration/test_phase2_iteration4_authority.py tests/integration/test_phase2_iteration5_issuer.py tests/integration/test_drawerrr_adapter.py tests/integration/test_gateway.py tests/unit/test_execution_and_evidence.py tests/unit/test_provenance.py tests/security/ -q`
   - **Exit code:** `0`
   - **Result:** `168 passed, 3 skipped in 16.59s`
2. **Mypy (full package):**
   `python -m mypy aegis`
   - **Exit code:** `0`
   - **Result:** `Success: no issues found in 110 source files`
3. **Ruff (changed & new M3.2 files):**
   `drawerrr_venv/Scripts/ruff.exe check aegis/execution/worker/process_control.py aegis/execution/worker/worker_config.py aegis/execution/worker/worker_launcher.py aegis/execution/docker_sandbox.py aegis/execution/sandbox.py tests/integration/test_m32_sandbox_hardening.py`
   - **Exit code:** `0`
   - **Result:** `All checks passed!`

## Skipped Tests (3 Total)
1. `test_docker_sandbox_runner_real_execution` — Docker daemon unavailable (`npipe:////./pipe/docker_engine` not running).
2. `test_sandbox_symlink_rejection` — Unprivileged Windows host lacks symlink creation permission (`WinError 1314`).
3. 1 pre-existing skip inside the regression suite (unchanged from M3.2a/Phase 2 baseline).

## Regression Integrity
- All Phase 2, M3.1 out-of-process authority, M3.1 multi-process replay, gateway, unit, and security invariant tests passed with zero regressions.
- No Phase 1 or Phase 2 benchmark artifacts were modified.
