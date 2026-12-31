# AEGIS M4.1 Final Source Correction Report

## Scope
Targeted corrections on `phase4/live-runtime-eval` before re-running Ubuntu CI:
- **F1 — Process Ownership:** Removed external `os.waitpid()` inside `terminate_process_group()` so `subprocess.Popen` remains the sole owner of its direct child.
- **F2 — Network Egress Classification:** Replaced broad `OSError` blocking check with strict structured outcome classification consistent with Docker `--network none`.
- **F3 — Docker Worker Auth Fix:** Preserved untouched (`--mount` syntax without `,rw`, `,readonly`, non-root `--user 65534:65534`, dedicated `0o755` `docker_auth_ws` / `0o644` `ci_probe.txt`, valid-secret success & invalid-secret denial).

Previous commits (`3afe2d1`, `a7aafba`, `b144be9`, `ee89456`, `e41508c`) are preserved without amendment. Nothing was pushed, and M4.2 was not started.

## Changes Made

### F1 — `aegis/execution/worker/process_control.py` & `aegis/evaluation/m4/m41/runtime_probes.py`
- Replaced `reap_pid: int | None = None` / `_try_reap_pid()` (which called `os.waitpid` directly) with `reap_fn: Callable[[], object] | None = None`.
- Updated `run_posix_descendant_cleanup_probe()` to pass `reap_fn=proc.poll` so `Popen` reaps its own direct child via its own API and preserves `proc.returncode`.
- Surviving non-zombie descendants in the same PGID continue to keep `os.killpg(pgid, 0)` alive and return `False`.

### F2 — `aegis/evaluation/m4/m41/runtime_probes.py`
- Updated `DOCKER_EGRESS_PROBE_CODE` to emit structured JSON objects containing `outcome`, `errno`, `errno_name`, `exc_class`, and `message`.
- Added `classify_docker_egress_payload()` with explicit allowlists:
  - `ACCEPTED_TCP_ISOLATION_OUTCOMES`: `ENETUNREACH`, `EHOSTUNREACH`, `EACCES`, `EPERM`
  - `ACCEPTED_DNS_ISOLATION_OUTCOMES`: `DNS_FAILURE`, `ENETUNREACH`, `EHOSTUNREACH`, `EACCES`, `EPERM`
- `CONNECTED`, `RESOLVED`, `ECONNREFUSED`, `TIMEOUT`, generic `OS_ERROR`, and `UNEXPECTED_ERROR` all fail the probe.
- Malformed JSON, timeout, non-zero exit code, and unverified cleanup all fail closed while preserving raw diagnostics.

### Regression Tests — `tests/integration/test_m41_linux_docker.py`
- Updated `test_terminate_process_group_reaps_via_popen_poll_without_waitpid()` to forbid `os.waitpid` calls, verify `proc.poll()` is invoked, and verify a surviving non-zombie descendant returns `False` even after leader poll returns `0`.
- Added `test_docker_egress_classification_distinguishes_all_outcomes()` covering every accepted and rejected TCP/DNS outcome plus malformed JSON, non-zero exit, timeout, and failed cleanup.

## Local Validation Results (Windows Host)
- **pytest:** `207 passed, 3 skipped in 14.75s`
- **mypy:** `Success: no issues found in 126 source files`
- **ruff:** `All checks passed!`
- Live Linux/Docker execution is **not** claimed from Windows and awaits the next authorized Ubuntu CI run.
