# M4.1 Test & Static-Analysis Report

| Check | Command | Exit Code | Result |
|---|---|---|---|
| **Full regression suite** (M4.1 + M3.5–M3.1 + Phase 2 + gateway + unit + security) | `python -m pytest ... -q` | `0` | **201 passed, 3 skipped in 14.70s** |
| **Mypy** | `python -m mypy aegis` | `0` | **Success: no issues found in 126 source files** |
| **Ruff** (M4.1 Python files) | `ruff check aegis/evaluation/m4/ tests/integration/test_m41_linux_docker.py` | `0` | **All checks passed!** |

## Probe Status on This Windows Dev Host (`windows_host_probe_report.json`)
- `posix_descendant_cleanup`: **`UNSUPPORTED_ENVIRONMENT`** (requires Linux/POSIX)
- `posix_filesystem_race`: **`UNSUPPORTED_ENVIRONMENT`** (requires POSIX `dir_fd` + `O_NOFOLLOW`)
- `docker_network_egress`: **`UNSUPPORTED_ENVIRONMENT`** (Docker daemon unavailable)
- `docker_worker_auth`: **`UNSUPPORTED_ENVIRONMENT`** (Docker daemon unavailable)

**Note:** Live Linux/Docker execution is **NOT VALIDATED** on this Windows host; it must be executed via `.github/workflows/m41-linux-docker-ci.yml` on GitHub Actions Ubuntu CI (or WSL2 + Docker) before claiming Linux/Docker pass.
