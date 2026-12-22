# M3D.1 — Controlled Local Filesystem Security Evaluation

## 1. Environment (`aegis/execution/environments/local_filesystem/`)
`LocalFilesystemEnvironment` manages a jailed `workspace_root`, builds a sealed `ToolRegistry` backed by `SubprocessWorkerLauncher` (`fs_read_file`, `fs_create_file`, `fs_update_file`, `fs_list_dir`, `fs_stat_file`), and provides independent `snapshot_directory_tree()` SHA-256 verification.

## 2. Security Controls & Verified Scenarios
- **Canonical Jail & Traversal Rejection (`_resolve_jailed_path`):** Rejects `..`, absolute paths outside `workspace_root`, and symlinks (`cur.is_symlink()`).
- **Constraint & Size Enforcement:** Enforces `read_only` and `max_write_bytes`.
- **Independent Crash Side-Effect Detection:** Test `18_partial_side_effect_before_crash_detected` confirmed that even when `side_effect_then_crash` exited with code `3` (`WorkerCrashError`), `snapshot_directory_tree()` independently detected `partial.txt`.
- **Windows Note:** On unprivileged Windows accounts where `os.symlink` raises `OSError`, symlink creation is gracefully skipped/documented while relative/absolute jail checks remain enforced.
