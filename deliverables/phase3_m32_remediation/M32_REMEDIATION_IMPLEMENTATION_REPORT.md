# M3.2 Independent Review Remediation — Implementation Report

- **Branch:** `phase2/security-remediation`
- **Base M3.2b–f Commit:** `79ee3d2127e79f1742425ce06a6214a8a1ce85ee`
- **M3.2a Commit:** `e21b872b463786506e92af5b772a2a3893dc7447`
- **Host:** Windows (Python 3.13.3); Docker daemon unavailable.

## Summary of Corrections
1. **Windows Job Object suspended startup** (`process_control.py`, `worker_launcher.py`): Explicit `ctypes` `argtypes`/`restype` for all Win32 handle/thread APIs (`restype = ctypes.c_void_p` for handle-returning APIs), `CREATE_SUSPENDED` launch, Job Object assignment while suspended, and `ResumeThread` only after assignment succeeds. Assignment failure kills the suspended process and fails closed.
2. **POSIX process-group cleanup** (`process_control.py`, `worker_launcher.py`): `terminate_process_group()` now polls `os.killpg(pgid, 0)` instead of `os.kill(pgid, 0)`, rejects invalid/self PGIDs, handles `ProcessLookupError`/`PermissionError` safely, returns `bool`, and is called in `finally` even when the group leader has already exited.
3. **Docker backend integration** (`worker_config.py`, `worker_launcher.py`, `docker_sandbox.py`): Added `execution_backend: Literal["subprocess", "docker"]` and `docker_image` to `WorkerConfig`. `_run_in_docker()` routes signed `WorkerExecutionRequest`s through `DockerSandboxRunner` without host fallback, preserving correlation IDs and timeout enforcement.
4. **Docker bounded output & verified cleanup** (`docker_sandbox.py`): Replaced buffered `subprocess.run(capture_output=True)` with `Popen` + `_BoundedStreamReader` threads enforcing a real RAM cap at `max_output_bytes` while draining pipes. Replaced silent cleanup suppression with `_cleanup_container()`, reporting `cleanup_verified` and `cleanup_error` explicitly.
5. **Filesystem race hardening** (`sandbox.py`): `write_file_atomic()` and `open_safe_read()` share `_validate_relative_path()`, use stepwise `dir_fd` + `O_DIRECTORY | O_NOFOLLOW` directory walking on POSIX, `O_CREAT | O_EXCL | O_NOFOLLOW` temp files, and `os.replace(..., src_dir_fd=dir_fd, dst_dir_fd=dir_fd)`. Windows fallback re-verifies the full path chain before replace and explicitly documents its non-equivalence.
