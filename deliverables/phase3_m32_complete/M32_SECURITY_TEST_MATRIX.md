# M3.2 Security Test Matrix

File: `tests/integration/test_m32_sandbox_hardening.py` (17 test cases)

| Test Case | Milestone | Type | Result |
|---|---|---|---|
| `test_windows_job_object_terminates_descendant_on_close` | M3.2b | Native Windows OS | **PASSED** |
| `test_windows_job_object_explicit_terminate_and_reuse_guard` | M3.2b | Native Windows OS | **PASSED** |
| `test_worker_config_validates_resource_bounds` | M3.2c | Unit | **PASSED** |
| `test_worker_launcher_scrubs_secrets_and_binds_tmp_dir` | M3.2c | Unit | **PASSED** |
| `test_worker_launcher_executes_authorized_read_in_isolated_subprocess` | M3.2b/c | Native Windows Integration | **PASSED** |
| `test_build_hardened_docker_command_contains_required_flags` | M3.2d | Unit | **PASSED** |
| `test_build_hardened_docker_command_rejects_empty_command` | M3.2d | Unit | **PASSED** |
| `test_docker_sandbox_runner_fails_closed_when_unavailable` | M3.2d | Unit (Fail-Closed) | **PASSED** |
| `test_docker_sandbox_runner_real_execution` | M3.2d | Docker Runtime | **SKIPPED** (daemon unavailable) |
| `test_sandbox_write_atomic_and_open_safe_read` | M3.2e | Integration | **PASSED** |
| `test_sandbox_open_safe_read_rejects_escape_paths[6 cases]` | M3.2e | Adversarial Unit | **PASSED (6/6)** |
| `test_sandbox_symlink_rejection` | M3.2e | OS Symlink | **SKIPPED** (`WinError 1314`) |

Summary: **15 passed, 2 skipped, 0 failed** in `test_m32_sandbox_hardening.py`.
Combined suite (M3.2 + M3.1 + Phase 2 + gateway + unit + security): **168 passed, 3 skipped, 0 failed**.
