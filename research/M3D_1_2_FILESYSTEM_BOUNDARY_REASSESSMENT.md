# M3D.1.2 — Filesystem Boundary Reassessment

## 1. Handle-Based Access & Reparse Checks (`aegis/execution/worker/subprocess_worker.py`)
- `_resolve_jailed_path()` now checks `os.path.isjunction()` in addition to `is_symlink()`, drive qualifiers, UNC paths, and `..` traversal.
- `_execute_fs_tool()` uses `os.open` / `os.fdopen` (`O_RDONLY`, `O_WRONLY | O_CREAT | O_EXCL` / `O_TRUNC`) immediately after validation to minimize the TOCTOU window (without claiming kernel-level race-free isolation).

## 2. Windows Privilege Reassessment (`experiments/results/m3d1_2/fs_reassessment_results.json`)
- `windows_junction_escape`: **`NOT_TESTED`** (`Access is denied.` on `mklink /J` in this sandboxed environment).
- `symlink_escape`: **`NOT_TESTED`** (`WinError 1314` on unprivileged Windows).
- Both are explicitly recorded as `NOT_TESTED` rather than passed; running in a Windows Developer Mode or CI environment with `SeCreateSymbolicLinkPrivilege` is required to exercise OS symlink/junction creation live.
