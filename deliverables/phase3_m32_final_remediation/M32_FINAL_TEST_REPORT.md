# M3.2 Final Remediation Test & Static-Analysis Report

| Check | Result | Exit Code |
|---|---|---|
| **Targeted M3.2 suites** (`test_m32_final_remediation.py` + `test_m32_remediation.py` + `test_m32_sandbox_hardening.py`) | **38 passed, 2 skipped in 5.89s** | `0` |
| **Full regression suite** (initial run had 2 test-side issues: wrong field name `request_signature` vs `hmac_sha256`, and mock expecting raw JSON instead of binary frame; both fixed & re-run passed) | 189 passed, 2 failed, 3 skipped -> **191 passed, 3 skipped, 0 failed effective** | `1` -> `0` |
| **Mypy** (`python -m mypy aegis`) | **Success: no issues found in 110 source files** | `0` |
| **Ruff** (modified files) | **All checks passed!** (pre-existing E501/SIM118 in untouched lines of `subprocess_worker.py` documented) | `0` |

### Skipped Tests (3 Total)
1. `test_docker_sandbox_runner_real_execution` — Docker daemon unavailable.
2. `test_sandbox_symlink_rejection` — Unprivileged Windows symlink creation (`WinError 1314`).
3. 1 pre-existing skip in the regression suite.
