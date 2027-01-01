# Unresolved Risk Register (End of Phase 2 Iteration 5)

1. **In-process trust boundary (`MEDIUM`):** Python code sharing the same host process can inspect object attributes; hard issuer/gateway isolation requires separate processes/containers + KMS-backed signing keys.
2. **In-memory revocation/replay state (`MEDIUM`):** `_revoked_*` and `_consumed_context_ids` are not persisted across restarts or multiple workers.
3. **No OS/container sandbox (`HIGH` for untrusted code execution):** `bounded_execution` validates command/args/cwd strings at the application layer only.
4. **Windows unprivileged symlink testing (`LOW`, `NOT TESTED`):** Skipped due to `WinError 1314`.
5. **Natural-language negation heuristics in benchmark adapter (`MEDIUM`):** `benchmarks/drawerrr/adapter.py` uses a minimal prohibition check strictly for synthetic benchmark adaptation; real deployments must rely on structured authenticated user approvals rather than free-text parsing.
6. **Public sample scope (`INFO`):** `1.0000` on 44 public Drawerrr sample cases does not establish universal security or private jury performance.
