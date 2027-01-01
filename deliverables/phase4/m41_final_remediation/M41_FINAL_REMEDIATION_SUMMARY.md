# AEGIS M4.1 Final Review Remediation Summary

## Scope
Targeted remediation for the remaining independent-review findings on M4.1 before M4.2:
1. **F1 — True Concurrent POSIX Directory-Swap Race** (`aegis/evaluation/m4/m41/runtime_probes.py`)
2. **F3 — Workflow Failure Propagation** (`.github/workflows/m41-linux-docker-ci.yml`)
3. **Regression Validation & Unit Coverage** (`tests/integration/test_m41_linux_docker.py`)

M4.2 was **not** started. Existing commits `ee894567827ea41c44cf8b66b6add2e819327ff9` and `b144be938f24cf97a8105eae0c95efb0ab630cfe` are preserved intact.

## Changes Made

### 1. F1 — `run_concurrent_dir_swap_race()` and `run_posix_filesystem_race_probe()`
Replaced the sequential `rename -> symlink -> read -> restore` loop in `aegis/evaluation/m4/m41/runtime_probes.py` with `run_concurrent_dir_swap_race()`, which runs two concurrent OS threads (`aegis-m41-race-mutator` and `aegis-m41-race-reader`) synchronized with three `threading.Barrier(2)` handshakes and a `mutator_active` `threading.Event`:
- Records `iterations`, `reader_attempts`, `overlapping_attempts`, `symlink_activations`, `blocked_reads`, `safe_reads`, `outside_secret_leaked`, `mutator_error`, `reader_error`, and `threads_alive_after`.
- Fails if `leaf_symlink_blocked` is False, `outside_secret_leaked` is True, `mutator_error` or `reader_error` is present, threads remain alive, or any of `symlink_activations`, `overlapping_attempts`, `blocked_reads`, or `safe_reads` is zero.
- Uses `try`/`finally` cleanup with barrier aborting so threads never deadlock and temporary symlink/directory state is always restored.

### 2. F3 — `set -euo pipefail` in GitHub Actions CI
Added `set -euo pipefail` to all 6 `run:` blocks using `tee` in `.github/workflows/m41-linux-docker-ci.yml`:
1. Environment metadata capture
2. Hardened Docker image build
3. Structured M4.1 runtime probes
4. M4.1 Linux and Docker pytest
5. M3.2 Linux sandbox regression pytest
6. Static analysis (`mypy` + `ruff`)

### 3. Unit Test Coverage
Added `test_concurrent_dir_swap_race_detects_vulnerable_and_passes_hardened()` in `tests/integration/test_m41_linux_docker.py` verifying that the concurrent race harness detects an intentionally leaking reader (`outside_secret_leaked is True`) and passes a blocking reader (`outside_secret_leaked is False`, `blocked_reads >= 1`).

## Validation Results (Windows Host)
- **pytest:** `203 passed, 3 skipped in 19.88s`
- **mypy:** `Success: no issues found in 126 source files`
- **ruff:** `All checks passed!` (`aegis/evaluation/m4/` and `tests/integration/test_m41_linux_docker.py`)

## Environment Limitations (Honestly Reported)
- This host is Windows without a running Docker daemon (`npipe:////./pipe/docker_engine` unavailable) and without unprivileged symlink creation (`WinError 1314`).
- The four live Linux/Docker runtime probes (`posix_descendant_cleanup`, `posix_filesystem_race`, `docker_network_egress`, `docker_worker_auth`) return `UNSUPPORTED_ENVIRONMENT` on Windows and are **not** claimed as live Linux/Docker passes.
- Real POSIX and Docker enforcement evidence must come from the GitHub Actions Ubuntu CI run (`.github/workflows/m41-linux-docker-ci.yml`).
