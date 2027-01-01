# Path Security Hardening Report (Iteration 3)

Shared function `validate_path_prefix(raw_path, raw_prefix, *, sandbox_root=None)` in `aegis/engines/enforcement/constraint_enforcer.py` is called by both `ToolRegistry._validate_authorized()` (passing `sandbox_root=self._sandbox.root`) and `ExecutionVerifier.verify()`.

Explicitly rejected path classes:
- Empty / whitespace-only paths
- Null bytes (`\x00`)
- POSIX absolute paths (`/etc/passwd`, `/safe/file.txt`)
- Windows drive-qualified paths (`C:\...`, `C:/...`)
- Windows UNC & extended paths (`\\server\...`, `//server/...`, `\\?\...`, `\\.\...`)
- Traversal segments (`..`) checked **before** `posixpath.normpath()`
- Sibling-prefix bypass (`safe2/file.txt`, `safe-other/file.txt`)
- Case mismatch (`SAFE/file.txt` against `safe`)
- Symlink escapes outside `sandbox_root` or `prefix` when `sandbox_root` is provided.
