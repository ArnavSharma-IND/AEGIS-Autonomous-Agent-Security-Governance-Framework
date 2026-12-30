# M3.2 Known Limitations

1. **Docker runtime not verified on this host:** Docker daemon is not running (`npipe:////./pipe/docker_engine` unavailable). `DockerSandboxRunner` fails closed and its argv construction is unit-tested, but live container isolation (`--network none`, `--read-only`, `--cap-drop ALL`, `--pids-limit`) must be verified on a Docker-enabled host.
2. **POSIX/Linux controls not OS-tested on this host:** `terminate_process_group()`, POSIX `resource.setrlimit` `preexec_fn`, and stepwise `dir_fd` + `O_NOFOLLOW` are implemented and type-checked, but require Linux CI execution for runtime verification.
3. **POSIX process-group escape:** `setsid()` in a malicious descendant can escape a POSIX process group; stronger containment requires Linux cgroups or the Docker backend.
4. **`RLIMIT_NPROC` intentionally omitted:** Not set silently in `_build_posix_preexec()` because Linux enforces `RLIMIT_NPROC` per real UID across the entire host rather than per worker process tree.
5. **Windows symlink test skipped:** Unprivileged Windows user lacks symlink creation permission (`WinError 1314`).
6. **Windows NTFS ACLs vs POSIX `chmod`:** POSIX mode bits (`0o600`) do not replace NTFS ACLs on Windows.
7. **`OfflineExecutionGuard` scope:** Remains an application-layer defence, **not** OS-level network isolation.
8. **Phase 1/Phase 2 baselines preserved:** Unmodified; M3.2 does not alter benchmark scoring or earlier accepted commits.
