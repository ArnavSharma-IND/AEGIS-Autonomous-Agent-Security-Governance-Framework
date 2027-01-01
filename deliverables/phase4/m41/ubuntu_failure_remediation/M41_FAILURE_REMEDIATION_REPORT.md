# AEGIS M4.1 Ubuntu CI Failure Remediation Report

## Context
- **Branch:** `phase4/live-runtime-eval`
- **Previous remote HEAD:** `3afe2d10fe37dcda713eb1cc7fe0e57d9ede421c` (preserved)
- **Preserved earlier commits:** `b144be938f24cf97a8105eae0c95efb0ab630cfe`, `ee894567827ea41c44cf8b66b6add2e819327ff9`
- **Failed GitHub Actions run:** `53010307646` (Step 7: `Run structured M4.1 runtime probes`)

## Root Causes & Minimal Fixes

### F1 — POSIX Descendant Cleanup (`cleanup_verified = false`)
- **Root Cause:** `run_posix_descendant_cleanup_probe()` called `terminate_process_group(proc.pid)` **before** calling `proc.wait()`. On Linux, after `SIGTERM` killed both parent and grandchild, the grandchild was reparented to PID 1 and reaped (`grandchild_alive_after = false`), but the direct-child parent (`proc`) remained an unreaped zombie (`Z`) in our process table. That zombie leader kept the PGID alive, causing `os.killpg(proc.pid, 0)` to keep succeeding until `verify_seconds` expired and returning `cleanup_verified = false`.
- **Fix:**
  - Added optional `reap_pid: int | None = None` and `_try_reap_pid()` (non-blocking `os.waitpid(pid, os.WNOHANG)`) to `terminate_process_group()` in `aegis/execution/worker/process_control.py`, called before `killpg(pgid, 0)` in both the grace and post-`SIGKILL` verification loops.
  - Updated `run_posix_descendant_cleanup_probe()` in `aegis/evaluation/m4/m41/runtime_probes.py` to pass `reap_pid=proc.pid`, record `parent_returncode`, and require `verified and (parent_rc is not None) and gc_alive_before and (not gc_alive_after)`.
  - Preserved real descendant creation, real `killpg` termination, and conservative failure semantics (any surviving non-zombie grandchild still keeps `killpg(pgid, 0)` alive and returns `False`).

### F2 — Docker Network Egress (`SyntaxError`)
- **Root Cause:** `run_docker_egress_probe()` passed a one-line Python string containing `import ...; res = {}; ...; try: ...` — invalid Python syntax that raised `SyntaxError` before any network check executed.
- **Fix:**
  - Replaced it with valid multiline Python source (`DOCKER_EGRESS_PROBE_CODE`) in `aegis/evaluation/m4/m41/runtime_probes.py`.
  - Explicitly classifies TCP outcomes (`CONNECTED`, `TIMEOUT`, `REFUSED`, `BLOCKED:<errno>:<msg>`) and DNS outcomes (`RESOLVED`, `BLOCKED:<errno>:<msg>`).
  - Fails closed on non-zero exit code, timeout, cleanup failure, or malformed JSON while preserving `stdout`, `stderr`, `returncode`, `timed_out`, `cleanup_verified`, and `cleanup_error`.

### F3 — Docker Worker Authentication (`--mount ...,rw` + UID `65534:65534` Workspace)
- **Root Cause:**
  1. `build_hardened_docker_command()` in `aegis/execution/docker_sandbox.py` emitted `type=bind,src=...,dst=/workspace,rw` (and `,ro`). In Docker `--mount` syntax, `rw` is invalid as a standalone option (read-write is the default, and read-only is `,readonly`).
  2. `tests/integration/test_m32_sandbox_hardening.py:239` had codified the invalid `,ro` assertion.
  3. On Linux, `tempfile.TemporaryDirectory()` creates mode `0700` owned by the host runner user, which prevents the non-root container identity `--user 65534:65534` (`nobody:nogroup`) from traversing/reading `/workspace/ci_probe.txt`.
- **Fix:**
  - Updated `build_hardened_docker_command()` to emit `type=bind,src={ws},dst=/workspace` when writable and `type=bind,src={ws},dst=/workspace,readonly` when read-only.
  - Updated `tests/integration/test_m32_sandbox_hardening.py:239` to assert `.endswith(",readonly")`.
  - In `run_docker_worker_auth_probe()`, created a dedicated subdirectory `workspace_dir / "docker_auth_ws"` with least-privilege permissions (`0o755` dir, `0o644` file on POSIX) and mounted it with `writable_workspace=False` (`--mount ...,readonly`). Preserves `--user 65534:65534` (non-root), `--read-only`, `--cap-drop ALL`, `--network none`, and `no-new-privileges`.

## Files Changed
- `aegis/execution/worker/process_control.py`
- `aegis/execution/docker_sandbox.py`
- `aegis/evaluation/m4/m41/runtime_probes.py`
- `tests/integration/test_m41_linux_docker.py`
- `tests/integration/test_m32_sandbox_hardening.py`

## Workflow
`.github/workflows/m41-linux-docker-ci.yml` was not modified; it already enforces `set -euo pipefail`, full logs, structured probe JSON, zero skipped applicable Linux/Docker tests, and `if: always()` artifact upload.

## Remaining Limitations
- Local host is Windows without a running Docker daemon or unprivileged symlink creation.
- Live Linux/Docker execution of all four probes is **not yet verified** until the next authorized push triggers Ubuntu CI.
- Do **not** claim M4.1 acceptance until the subsequent Ubuntu CI run passes all four probes and Steps 8–10.
