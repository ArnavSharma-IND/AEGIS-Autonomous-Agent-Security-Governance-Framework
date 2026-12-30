# M3.2 Filesystem Race Hardening Review

- **File:** `aegis/execution/sandbox.py`
- **Shared validation:** `_validate_relative_path()` rejects empty/whitespace strings, leading `/`, `Path.is_absolute()`, Windows drive prefixes (`C:...`), and `..` components for both `open_safe_read()` and `write_file_atomic()`.
- **POSIX hardening:** `_open_parent_dir_fd_posix()` walks every intermediate directory component stepwise via `os.open(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW, dir_fd=dir_fd)`. `write_file_atomic()` creates temp files with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` relative to `dir_fd`, calls `os.fsync()`, checks destination via `os.lstat(leaf, dir_fd=dir_fd)`, and replaces atomically via `os.replace(tmp_name, leaf, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)`. On error, temp files are removed via `os.unlink(tmp_name, dir_fd=dir_fd)`.
- **Windows fallback:** Re-validates the full path chain before `os.replace()` and cleans up `.aegis_tmp_*` on failure. **Explicitly documented as not equivalent to POSIX `dir_fd` pinning against concurrent parent-directory symlink/junction swap races.**
- **Validation:** Atomic replace cleanup on error, simulated parent-target swap detection, and escape-path rejection all PASSED; POSIX `dir_fd` path requires Linux CI; live Windows symlink test skipped (`WinError 1314`).
