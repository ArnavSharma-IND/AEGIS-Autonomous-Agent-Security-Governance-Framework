# M3.2c — Resource Hardening & Environment Sanitization Report

## Scope
Updated `aegis/execution/worker/worker_config.py` and `aegis/execution/worker/worker_launcher.py`.

## Resource Configuration (`WorkerConfig`)
Added validated optional bounds (Pydantic frozen model):
- `max_cpu_seconds`: `int | None` (`ge=1`, `le=300`) — CPU time limit (distinct from wall-clock timeout)
- `max_memory_bytes`: `int | None` (`ge=1_048_576`) — address-space limit (`RLIMIT_AS` on POSIX)
- `max_file_bytes`: `int | None` (`ge=1024`) — max created file size (`RLIMIT_FSIZE` on POSIX)
- `max_open_fds`: `int | None` (`ge=16`) — open file descriptor cap (`RLIMIT_NOFILE` on POSIX)
- `max_pids`: `int | None` (`ge=1`) — explicit PID cap for container/cgroup backends
- `tmp_dir`: `Path | None` — dedicated temp directory mapped to `TMP`, `TEMP`, and `TMPDIR`

## Distinction Between Limit Types
- **Wall-clock timeout** (`timeout_seconds`): enforced on parent via `proc.communicate(timeout=...)` on all platforms.
- **CPU-time limit** (`max_cpu_seconds` / `RLIMIT_CPU`): limits CPU seconds consumed on POSIX.
- **Address-space limit** (`max_memory_bytes` / `RLIMIT_AS`): limits virtual address space on POSIX (distinct from container cgroup memory `--memory`).
- **PID limit** (`max_pids`): enforced via Docker `--pids-limit`. `RLIMIT_NPROC` is **intentionally not** applied silently in `_build_posix_preexec()` because on Linux it is scoped per real UID across the host rather than per worker process tree.
- **File-descriptor limit** (`max_open_fds` / `RLIMIT_NOFILE`): enforced on POSIX when configured.

## Environment Sanitization (`_scrubbed_env`)
- Copies only keys explicitly listed in `allowed_env_vars`.
- Sets `PYTHONPATH` to the AEGIS workspace root and `PYTHONNOUSERSITE=1`.
- Binds `TMP`, `TEMP`, `TMPDIR` to `config.tmp_dir` when set.
- Verified that `AEGIS_SUPER_SECRET`, `AWS_SECRET_ACCESS_KEY`, and `OPENAI_API_KEY` are excluded.

## Validation Status
| Control | Status | Evidence |
|---|---|---|
| `WorkerConfig` bound validation | **UNIT-TESTED** | `test_worker_config_validates_resource_bounds` PASSED |
| Env secret scrubbing + `tmp_dir` binding | **UNIT-TESTED** | `test_worker_launcher_scrubs_secrets_and_binds_tmp_dir` PASSED |
| POSIX `resource.setrlimit` `preexec_fn` | **IMPLEMENTED — NOT OS-TESTED HERE** | Windows host; requires Linux CI |
