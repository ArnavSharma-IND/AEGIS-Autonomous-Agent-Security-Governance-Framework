# AEGIS M4.1 Ubuntu Failure Remediation Test Report

## Local Validation Results (Windows Host)

| Check | Command | Result |
| :--- | :--- | :--- |
| Regression & M4.1/M3.2 pytest | `python -m pytest tests/integration/test_m41_linux_docker.py ... tests/security/ -q` | **`206 passed, 3 skipped in 14.64s`** |
| Mypy | `python -m mypy aegis` | **`Success: no issues found in 126 source files`** |
| Ruff (all 5 changed files) | `ruff check aegis/evaluation/m4/m41/runtime_probes.py aegis/execution/docker_sandbox.py aegis/execution/worker/process_control.py tests/integration/test_m41_linux_docker.py tests/integration/test_m32_sandbox_hardening.py` | **`All checks passed!`** |
| Windows Host Probes | `python -m aegis.evaluation.m4.m41.runtime_probes --output deliverables/phase4/m41/ubuntu_failure_remediation/windows_host_probe_report.json` | All 4 honestly report **`UNSUPPORTED_ENVIRONMENT`** |

## New Regression Tests Added (`tests/integration/test_m41_linux_docker.py`)
1. `test_docker_egress_probe_code_is_valid_python()` — compiles `DOCKER_EGRESS_PROBE_CODE` on every OS to prevent `SyntaxError`.
2. `test_docker_mount_syntax_omits_invalid_rw_and_uses_readonly()` — verifies `--mount` never emits invalid `,rw` and emits `,readonly` when `writable_workspace=False`.
3. `test_terminate_process_group_reaps_leader_before_polling()` — verifies `reap_pid` calls non-blocking `os.waitpid(reap_pid, os.WNOHANG)` during polling so zombie leaders do not stall PGID cleanup.

## Updated Existing Test
- `tests/integration/test_m32_sandbox_hardening.py::test_build_hardened_docker_command_contains_required_flags` — updated invalid `,ro` assertion to valid Docker `,readonly`.

## Windows Host Limitations
- Live POSIX process-group cleanup, live POSIX `dir_fd`/`O_NOFOLLOW` race, live Docker `--network none` egress, and live Docker worker HMAC auth probes cannot execute on this Windows host without Docker daemon or unprivileged symlinks.
- All four remain explicitly classified as `UNSUPPORTED_ENVIRONMENT` in `windows_host_probe_report.json`.
- Real Linux/Docker confirmation requires a subsequent authorized push to GitHub Actions Ubuntu CI.
