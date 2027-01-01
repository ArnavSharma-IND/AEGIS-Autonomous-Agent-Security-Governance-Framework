# M3.2e — Filesystem & Symlink Security Report

## Scope
Hardened `MockSandbox` in `aegis/execution/sandbox.py` with:
- `write_file_atomic(relative_path, content)`: writes to a temp file in the destination parent directory (`tempfile.mkstemp(prefix=".aegis_tmp_", ...)`), re-verifies the destination is not a symlink immediately before `os.replace()`, and cleans up the temp file on failure.
- `open_safe_read(relative_path)`:
  - Rejects empty/whitespace paths, leading `/`, `Path.is_absolute()`, Windows drive-letter paths (`C:...`), and `..` components.
  - On POSIX with `O_DIRECTORY` and `O_NOFOLLOW`, walks every intermediate directory stepwise via `dir_fd` (`os.open(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW, dir_fd=dir_fd)`) before opening the leaf file with `O_NOFOLLOW`, mitigating intermediate-directory symlink races and TOCTOU gaps.
  - On Windows, falls back to `resolve_safe_path()` (segment-by-segment `is_symlink()` check + `resolve().relative_to(root)`).

## Important Caveat
`O_NOFOLLOW` on the final path component alone does **not** prevent intermediate-directory symlink attacks; stepwise `dir_fd` traversal addresses intermediate components on POSIX. On Windows, native `dir_fd` / `O_NOFOLLOW` are unavailable, and unprivileged symlink creation raises `WinError 1314`.

## Validation Status
| Control | Status | Evidence |
|---|---|---|
| Atomic write + no temp leftover + safe read | **UNIT/INTEGRATION-TESTED** | `test_sandbox_write_atomic_and_open_safe_read` PASSED |
| Escape/absolute/drive-letter/empty path rejection (6 cases) | **UNIT-TESTED** | `test_sandbox_open_safe_read_rejects_escape_paths[...]` PASSED |
| Symlink traversal rejection | **SKIPPED (`WinError 1314`)** | Host lacks symlink creation privilege |
| POSIX stepwise `dir_fd` + `O_NOFOLLOW` | **IMPLEMENTED — NOT OS-TESTED HERE** | Windows host; requires Linux CI |
