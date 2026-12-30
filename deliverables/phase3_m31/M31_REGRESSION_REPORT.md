# M3.1 — Regression Report

| Check | Result |
|---|---|
| `drawerrr_venv`: M3.1 + Phase 2 (Iter 1–5) + Drawerrr + gateway + unit + provenance + security (11 modules) | **151 passed, 1 skipped** (`WinError 1314`) in `6.60s` |
| System Python `mypy` (`aegis/authority_service`, `aegis/gateway/interceptor.py`) | **Success: no issues found in 7 source files** |
| `drawerrr_venv` `ruff check` (M3.1 files + `interceptor.py`) | **40 findings** (`37 E501`, `1 SIM102`, `1 SIM105`, `1 F401`) |
| Full historical `python -m pytest -q` (outside `drawerrr_venv`) | Not re-run in M3.1 (no changes to existing Phase 1/2 enforcement semantics) |
| Phase 1 baseline artifacts | **Preserved untouched** |
