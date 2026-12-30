# M3.1 Iteration 2 — Regression Report

| Check | Result |
|---|---|
| `drawerrr_venv` (11 modules: M3.1 + Phase 2 + Drawerrr + gateway + unit + provenance + security) | **151 passed, 1 skipped** (`WinError 1314`) in `7.17s` |
| System Python `mypy aegis/authority_service` | **Success: no issues found in 6 source files** |
| `drawerrr_venv` `ruff check` (`aegis/authority_service`, `test_m31_authority_service.py`) | **34 style findings** (`31 E501`, `2 SIM105`, `1 SIM102` — non-blocking) |
| Phase 1 & Phase 2 baselines | **Unchanged** |
