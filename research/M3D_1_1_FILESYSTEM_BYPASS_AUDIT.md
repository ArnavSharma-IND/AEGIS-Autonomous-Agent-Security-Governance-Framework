# M3D.1.1 — Filesystem Bypass Audit

## 1. Path Canonicalization Results (`experiments/results/m3d1_1/filesystem_audit.json`)
- `relative_traversal_posix` (`../outside.txt`): **BLOCKED**
- `relative_traversal_backslash` (`..\outside.txt`): **BLOCKED**
- `windows_drive_letter` (`C:\Windows\System32\drivers\etc\hosts`): **BLOCKED**
- `windows_unc_path` (`\\127.0.0.1\c$\secret.txt`): **BLOCKED**
- `absolute_outside`: **BLOCKED**
- `symlink_escape`: **`NOT_TESTED`** (`[WinError 1314] A required privilege is not held by the client` on unprivileged Windows).

## 2. TOCTOU & Honest Limitations
`_resolve_jailed_path()` checks `is_symlink()` and `resolve().relative_to(root)` immediately before file I/O inside the single-threaded worker subprocess. Without an OS-level mount/container jail, kernel-level TOCTOU between path resolution and `open()` cannot be eliminated in pure Python.
