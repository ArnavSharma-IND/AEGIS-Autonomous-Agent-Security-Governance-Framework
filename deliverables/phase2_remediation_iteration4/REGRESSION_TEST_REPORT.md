# Regression Test Report (Iteration 4)

| Environment / Suite | Result |
|---|---|
| `drawerrr_venv` (Iter 4 + Iter 3 + Iter 2 + Phase 2 + Drawerrr + gateway + unit + provenance + security) | **137 passed, 1 skipped in 1.27s** |
| System Python `mypy` (`trusted_authority.py`, `controller.py`, `interceptor.py`) | **Success: no issues found in 3 source files** |
| `drawerrr_venv` `ruff check` (4 files) | **32 style findings** (`31 E501`, `1 UP037` — non-blocking) |
| Phase 1 baseline artifacts | **Byte-for-byte unchanged** |
