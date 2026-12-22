# AEGIS M3F.2 — Final Validation Report

**Date:** 2026-12-21  
**Baseline Comparison:** M3F.1 (`196 passed`, `2` mypy errors, `2,148` Ruff items, `28/28` manifests)

---

## Validation Results (Post-Final Edits)

| Check | Command / Scope | Result | Comparison to M3F.1 |
|---|---|---|---|
| **Focused Tests (Modified Files)** | `python -m pytest tests/integration/crewai/ tests/security/ -q` | **`16 passed in 4.17s`** | New targeted check |
| **Full Test Suite** | `python -m pytest -q` | **`196 passed in 432.67s (0:07:12)`**, `0` failed, `0` skipped | Matches `196` baseline |
| **Mypy Type Check** | `python -m mypy aegis` (`90` source files) | **`Success: no issues found in 90 source files`** | Reduced from `2` -> `0` via narrow `yaml`/`agentdojo` overrides |
| **Ruff Lint / Style** | `python -m ruff check aegis experiments tests --statistics` | **`2,142` items** (`133` `aegis`, `1,768` `experiments`, `241` `tests`) | Reduced from `2,148` -> `2,142` (`-2` in M3F.1, `-4` in M3F.2) |
| **Historical SHA-256 Manifests** | `m3e3_3`, `m3e4`, `m3e5`, `m3e6`, `m3e7` + `m3f_manifest.json` | **`28 / 28` intact** + all `5` figures & `2` tables intact | Unchanged (`0` broken) |
| **Markdown Link Check** | `README.md`, `REPRODUCIBILITY.md`, `research/AEGIS_RESEARCH_PAPER.md` | **`4 / 4` relative links valid (`0` broken)** | Clean |
| **Secret & Path Scan** | `223` files (`*.md`, `*.cff`, `*.toml`, `aegis/`, `docs/`, `experiments/*.py`, `tests/`, `research/M3F*.md`, `AEGIS_RESEARCH_PAPER.md`) | **`0` real secrets**; `0` user paths in `aegis/`, `docs/`, `experiments/*.py`, `README.md`, `REPRODUCIBILITY.md`, `AEGIS_RESEARCH_PAPER.md`. Synthetic `AIza...` test fixtures in `2` unit-test files; local `C:\Users\Arnav...` workspace path present only in internal `research/M3F*.md` audit logs. | Verified |
