# Regression Test Report (Iteration 3)

| Environment / Suite | Result |
|---|---|
| `drawerrr_venv`: Iter 3 + Iter 2 + Phase 2 + Drawerrr + gateway + unit + provenance + security | **127 passed, 1 skipped** (`WinError 1314` symlink test) in `1.54s` |
| System Python: `test_m3c1_4_constraint_boundary.py`, `test_m3c1_3_assurance.py`, `test_m3c1_2_validation.py`, `tests/cross_framework/` | **12 passed in 15.25s** (after `inspect.signature` fix for `_BrokenEnforcer` subclass in `tool_registry.py`) |
| System Python `mypy` (5 modified source files) | **Success: no issues found in 5 source files** |
| `drawerrr_venv` `ruff check` (6 files) | **50 style findings** (`47 E501`, `2 SIM102`, `1 I001` — non-blocking) |
| Phase 1 baseline artifacts | **Byte-for-byte unchanged** |
