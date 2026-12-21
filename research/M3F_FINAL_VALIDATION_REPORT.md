# AEGIS M3F — Final Validation Report

**Status:** PASS (OFFLINE REGRESSION & ARTIFACT VALIDATION COMPLETE)

## 1. Full Test Suite
- **Command:** `python -m pytest -q`
- **Result:** **`196 passed in 357.81s (0:05:57)`**, `0` failed, `0` skipped.
- **Scope:** Unit tests, security invariants, framework adapters (`Custom`, `LangGraph`, `CrewAI`, `AutoGen`), `SubprocessToolWorker` HMAC/replay/jailroot tests, AgentDojo offline integration, M3E.3–M3E.7 reproducibility and audit tests.

## 2. Static & Integrity Checks
- **Markdown Link Validation:** `7 / 7` internal links valid (`0` broken).
- **Historical Manifest Integrity:** `28 / 28` manifest entries across `m3e3_3`, `m3e4`, `m3e5`, `m3e6`, and `m3e7` verified SHA-256 intact (`experiments/results/m3f/m3f_manifest.json`).
- **Secret & Hardcoded Path Scan:** `0` leaked credentials or user-specific paths in `aegis/`, `experiments/*.py`, `tests/`, or `docs/`.
- **Type & Lint Checks:** `mypy aegis` checked `90` files (`6` minor stub/narrowing items); `ruff check` reported `2,125` style/formatting items (zero critical/security bugs).
