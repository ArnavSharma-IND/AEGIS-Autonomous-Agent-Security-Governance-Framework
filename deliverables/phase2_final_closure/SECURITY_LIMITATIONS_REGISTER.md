# Phase 2 — Security Limitations Register

1. **Synthetic Drawerrr authorization issuer (`MEDIUM`):** `benchmarks/drawerrr/adapter.py` serves as the test-harness issuer and uses a minimal prohibition check strictly for synthetic benchmark adaptation. Production deployments must place grant issuance behind an authenticated upstream policy/UI boundary.
2. **In-process issuer credential trust (`MEDIUM`):** Python code executing in the same host process can inspect object attributes; strong issuer/gateway separation requires separate processes/containers.
3. **Process-local HMAC key management (`MEDIUM`):** Signing keys are generated per authority instance via `secrets.token_bytes(32)`. Multi-process deployments require external KMS/secret-manager provisioning.
4. **Process-local replay/revocation state (`MEDIUM`):** `_revoked_context_ids`, `_revoked_goal_ids`, and `_consumed_context_ids` are in-memory sets and do not persist across restarts or share across workers.
5. **Absence of OS-level execution sandbox (`HIGH` for untrusted code execution):** `bounded_execution` validates command/argument/cwd strings at the application layer only.
6. **Windows unprivileged symlink testing (`LOW`, `NOT TESTED`):** Skipped due to `WinError 1314`; NTFS case-folding and OS-level TOCTOU races (`O_NOFOLLOW`) remain platform caveats.
7. **Remaining `mypy` annotation mismatch (`LOW`):** `aegis/execution/offline_guard.py:96` reports 1 `mypy` `[assignment]` error across 102 checked source files (`type: ignore[method-assign]` does not cover `[assignment]`). Not modified during closure to avoid reopening accepted implementation work.
8. **Pre-existing `ruff` style backlog (`LOW`):** `ruff check` reports `E501` line-length and minor style findings across modified modules.
9. **Public sample scope (`INFO`):** Drawerrr `in_scope_44` results apply solely to public sample cases, not private jury evaluations.
