# M3.2d — Hardened Docker Isolation Report

## Scope
Created `aegis/execution/docker_sandbox.py` and updated `Dockerfile` to run as non-root user `aegis`.

## Enforced Docker Run Flags (`build_hardened_docker_command`)
Every invocation builds an explicit argv list (no shell interpolation) containing:
- `--rm` (auto-remove container)
- `--network none` (network isolation — separate from `OfflineExecutionGuard` application-layer defence)
- `--read-only` (immutable root filesystem)
- `--cap-drop ALL` (drop all Linux capabilities)
- `--security-opt no-new-privileges` (prevent setuid/capability escalation)
- `--user <uid:gid>` (default `65534:65534`, non-root)
- `--cpus`, `--memory`, `--pids-limit` (explicit resource bounds)
- `--tmpfs /tmp:rw,noexec,nosuid,nodev,size=<size>` (controlled scratch space)
- Single minimal `--mount type=bind,src=<workspace>,dst=/workspace,<rw|ro>` (no Docker socket or sensitive host mounts)
- Guaranteed `docker rm -f <container>` in `finally` on every outcome (including timeout).

## Fail-Closed Behaviour
`DockerSandboxRunner.run()` checks `docker_available()` (`shutil.which("docker")` + `docker info`). If unavailable, it raises `ExecutionBoundaryError` and **refuses insecure host fallback**.

## Validation Status on This Host
- Docker CLI is installed at `C:\Users\Arnav Sharma\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe`.
- Docker daemon is **NOT running** (`npipe:////./pipe/docker_engine` unavailable).
- Therefore:
  - Command construction & flag verification: **UNIT-TESTED (PASSED)**
  - Empty-command rejection: **UNIT-TESTED (PASSED)**
  - Fail-closed when daemon unavailable: **UNIT-TESTED (PASSED)**
  - Real container execution (`test_docker_sandbox_runner_real_execution`): **SKIPPED — Docker daemon unavailable**
