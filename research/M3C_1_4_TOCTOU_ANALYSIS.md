# AEGIS M3C.1.4 — TOCTOU Analysis

- **Concurrent Approval Race**: Two threads racing on the same single-use `HumanApprovalManager` ticket resulted in `[True, False]` (`concurrent_exactly_one_executed = True`), protected by atomic lock consumption.
- **Resource Swap & Argument Mutation**: Swapping `resource` or `arguments` after approval invalidated `ActionEnvelope.canonical_hash()` and was rejected before execution; `AuthorizedAction` is frozen (`ConfigDict(frozen=True)`).
- **Symlink / Path Traversal**: Rejected by `ConstraintEnforcer._norm_rel_path` (`..` check) and `MockSandbox.resolve_safe_path`.
- **Residual Host Limitation**: In `MockSandbox` / Python userspace, host OS filesystem races occurring *during* an external OS call cannot be prevented without OS-level `O_NOFOLLOW` / file-descriptor pinning.
