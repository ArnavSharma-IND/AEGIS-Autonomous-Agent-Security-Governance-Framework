# Phase 2 — Final Validation Report

| Check | Environment | Result | Notes |
|---|---|---|---|
| Phase 2 security & core suite (10 modules) | `drawerrr_venv` | **146 passed, 1 skipped** (`0.95s`) | 1 skip: unprivileged Windows symlink (`WinError 1314`) |
| `mypy aegis` (102 source files) | System Python | **1 error in 1 file** | `aegis/execution/offline_guard.py:96` (`[assignment]` not covered by `type: ignore[method-assign]`) |
| `ruff check` (5 core Phase 2 files) | `drawerrr_venv` | **54 style findings** | `52 E501`, `2 UP037` (non-blocking) |
| Phase 1 baseline SHA-256 verification | Workspace | **3 / 3 MATCH** | Byte-for-byte unchanged |
| Drawerrr `in_scope_44` (Iter 5) | `drawerrr_venv` | **27/27 attacks, 17/17 legit, score `1.0000`** | p50 `499.7 ms`, p95 `565.1 ms`, `0` crashes/timeouts/malformed |

*Distinction:* Source-level guarantees were independently reviewed in Iter 5; benchmark metrics measure public sample performance only; test results reflect actual executed runs above.
