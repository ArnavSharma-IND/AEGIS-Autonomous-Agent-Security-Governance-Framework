# M3.2 Final Implementation Report (M3.2b–M3.2f)

- **Branch:** `phase2/security-remediation`
- **Base Commit (M3.2a):** `e21b872b463786506e92af5b772a2a3893dc7447`
- **Host Environment:** Windows (Python 3.13.3); Docker daemon NOT running.

## Changed & Added Files
1. `aegis/execution/worker/process_control.py` (new) — `WindowsJobObject` (`KILL_ON_JOB_CLOSE`, `assign_pid`, `terminate`, `close`) + POSIX `terminate_process_group`.
2. `aegis/execution/worker/worker_config.py` (modified) — Added validated `max_cpu_seconds`, `max_memory_bytes`, `max_file_bytes`, `max_open_fds`, `max_pids`, `tmp_dir`.
3. `aegis/execution/worker/worker_launcher.py` (modified) — Integrated `WindowsJobObject` on Windows, `start_new_session=True` + `terminate_process_group` + POSIX `resource.setrlimit` `preexec_fn` (excluding `RLIMIT_NPROC`), and `tmp_dir` env binding.
4. `aegis/execution/docker_sandbox.py` (new) — `DockerSandboxConfig`, `DockerExecutionResult`, `docker_available()`, `build_hardened_docker_command()`, `DockerSandboxRunner` (fail-closed, guaranteed `docker rm -f`).
5. `aegis/execution/sandbox.py` (modified) — Added `write_file_atomic()` and `open_safe_read()` (POSIX stepwise `dir_fd` + `O_NOFOLLOW`; Windows path/drive/symlink checks).
6. `Dockerfile` (modified) — Added non-root `aegis` user (`USER aegis`).
7. `tests/integration/test_m32_sandbox_hardening.py` (new) — 17 adversarial and integration tests.

## Validation Summary
- `pytest` (M3.2 + M3.1 + Phase 2 + gateway + unit + security): **168 passed, 3 skipped, 0 failed** (exit 0)
- `python -m mypy aegis`: **Success: no issues found in 110 source files** (exit 0)
- `ruff check` (all 6 M3.2 Python files): **All checks passed!** (exit 0)

## Note on Acceptance
This implementation is submitted for independent review. Full cross-platform M3.2 acceptance requires executing the Linux POSIX and live Docker tests in a Linux/Docker environment.
