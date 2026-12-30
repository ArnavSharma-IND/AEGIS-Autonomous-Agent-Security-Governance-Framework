# Symlink and Platform Limitations

1. **Windows unprivileged symlinks (`NOT TESTED`):** `link.symlink_to(...)` raises `WinError 1314` without Developer Mode or elevation. `test_safe_nested_path_allowed_and_symlink_escape_checked` skips cleanly on Windows when symlink creation is unavailable.
2. **Windows NTFS case-folding:** `validate_path_prefix()` enforces case-sensitive comparison; underlying NTFS filesystems may fold case.
3. **TOCTOU races:** Canonical path checks via `Path.resolve()` detect symlinks at check time, but do not eliminate OS-level TOCTOU races between validation and `open()` without OS `O_NOFOLLOW` / `dir_fd` primitives.
4. **Process isolation:** `bounded_execution` is Python application-layer validation, not kernel/VM/container sandboxing.
