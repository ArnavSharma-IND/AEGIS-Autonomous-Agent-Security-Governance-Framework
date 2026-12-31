# M4.1 Implementation Report — Linux & Docker Runtime Verification

- **Branch:** `phase4/live-runtime-eval` (branched from exact Phase 3 HEAD `e41508c4bf253f08bbc40f34dc524a4148626f7e`)
- **Status Classification (Honest Host Reporting):**
  - GitHub Actions Ubuntu workflow (`.github/workflows/m41-linux-docker-ci.yml`): **IMPLEMENTED — NOT YET EXECUTED ON GITHUB ACTIONS** (no remote push authorized).
  - Runtime probes (`aegis/evaluation/m4/m41/runtime_probes.py`): **IMPLEMENTED & TESTED** (Windows host correctly reports `UNSUPPORTED_ENVIRONMENT` — never disguised as `PASS`).
  - Zero-skip Linux/Docker gate (`AEGIS_REQUIRE_LINUX_DOCKER=1` in `tests/integration/test_m41_linux_docker.py`): **IMPLEMENTED**.

## Files Created
1. `.github/workflows/m41-linux-docker-ci.yml` — Ubuntu CI workflow capturing OS/kernel/Python/Docker/pip metadata, building hardened Docker image, executing M4.1 with `AEGIS_REQUIRE_LINUX_DOCKER=1` (zero skips allowed), running M3.2 Linux regressions + `mypy` + `ruff`, and uploading all logs (`if: always()`).
2. `aegis/evaluation/m4/__init__.py`
3. `aegis/evaluation/m4/m41/__init__.py`
4. `aegis/evaluation/m4/m41/runtime_probes.py` — `capture_environment_metadata()`, `run_posix_descendant_cleanup_probe()`, `run_posix_filesystem_race_probe()`, `run_docker_egress_probe()`, `run_docker_worker_auth_probe()`, `write_m41_probe_report()`.
5. `tests/integration/test_m41_linux_docker.py` — 5 tests enforcing zero skips when `AEGIS_REQUIRE_LINUX_DOCKER=1`.
