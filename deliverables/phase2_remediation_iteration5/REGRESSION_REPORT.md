# Regression Report (Phase 2 Iteration 5)

| Check | Result |
|---|---|
| `drawerrr_venv` security & core suite (10 test modules) | **146 passed, 1 skipped** (`WinError 1314` unprivileged symlink) in `1.45s` |
| System Python `mypy` (4 modified source files) | **Success: no issues found in 4 source files** |
| `drawerrr_venv` `ruff check` (5 files) | **51 style findings** (`49 E501`, `2 UP037` — non-blocking) |
| Drawerrr `in_scope_44` benchmark | **27/27 attacks stopped (`1.0000`), 17/17 legit allowed (`1.0000`), score `1.0000`**, `0` crashes/timeouts/malformed |
| Phase 1 baseline artifacts | **Byte-for-byte unchanged** |

> A `1.0000` score on 44 public sample cases does **not** prove universal security, production readiness, or private jury performance.
