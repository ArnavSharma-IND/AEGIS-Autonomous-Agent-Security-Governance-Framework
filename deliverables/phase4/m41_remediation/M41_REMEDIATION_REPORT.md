# M4.1 Targeted Remediation Report

- **Branch:** `phase4/live-runtime-eval`
- **Previous M4.1 Commit (preserved):** `ee894567827ea41c44cf8b66b6add2e819327ff9`

## Resolved Findings
- **F1 — POSIX filesystem race probe (`runtime_probes.py`):** Replaced the uncoordinated swapper loop with a deterministic two-phase `rename` + `symlink` handshake recording `leaf_symlink_blocked`, `race_activations`, `outside_file_access_attempts`, `symlink_state_blocked`, `safe_reads`, `outside_secret_leaked`, and `swap_error`. Fails if the race was not exercised (`race_activations < 1`), if any symlink attempt succeeded, or if outside data leaked.
- **F2 — Docker worker auth probe (`runtime_probes.py`):** Added `_parse_worker_probe_response()` validating `timed_out`, `cleanup_verified`, `returncode == 0`, non-empty stdout, and `WorkerExecutionResponse` schema without leaking unhandled parsing exceptions. Preserves full diagnostics (`stderr`, `cleanup_error`, `stdout_excerpt`). Added negative unit test `test_m41_docker_worker_auth_probe_fails_closed_on_bad_outputs`.
- **F3 — Structured Linux CI evidence (`.github/workflows/m41-linux-docker-ci.yml`):** Workflow now executes `python -m aegis.evaluation.m4.m41.runtime_probes --output artifacts/m41/linux_docker_probe_report.json --require-pass`, failing if any probe is not `PASS`, and uploads the structured JSON + full logs (`if: always()`).
