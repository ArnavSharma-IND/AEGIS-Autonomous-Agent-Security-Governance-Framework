# M4.1 Remediation Test Report

| Check | Result | Exit Code |
|---|---|---|
| **Full regression suite** (M4.1 + M3.5–M3.1 + Phase 2 + gateway + unit + security) | **202 passed, 3 skipped in 20.23s** | `0` |
| **Mypy** (`python -m mypy aegis`) | **Success: no issues found in 126 source files** | `0` |
| **Ruff** (`aegis/evaluation/m4/ tests/integration/test_m41_linux_docker.py`) | **All checks passed!** | `0` |

Live Linux/Docker execution remains **`UNSUPPORTED_ENVIRONMENT` / NOT VALIDATED** on this Windows host until executed on GitHub Actions Ubuntu CI.
