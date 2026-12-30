# Path Security Validation (`path_prefix="safe"`)

Validated identically in BOTH `ConstraintEnforcer.enforce_pre_execution()` and `ExecutionVerifier.verify()` via `validate_path_prefix()`:

| Path | Result | Reason |
|---|---|---|
| `safe/file.txt` | **ALLOWED** | Matches `safe/` boundary |
| `safe/nested/file.txt` | **ALLOWED** | Matches `safe/` boundary |
| `/safe/file.txt` | **ALLOWED** | Relative-normalized to `safe/file.txt` |
| `safe2/file.txt` | **REJECTED** | Sibling-prefix bypass blocked |
| `safe-other/file.txt` | **REJECTED** | Sibling-prefix bypass blocked |
| `safe/../outside.txt` | **REJECTED** | Traversal segment `..` blocked |
| `safe\..\outside.txt` | **REJECTED** | Normalized backslash traversal blocked |
| `../safe/file.txt` | **REJECTED** | Traversal segment `..` blocked |
| `SAFE/file.txt` | **REJECTED** | Case-sensitive boundary enforcement |
| `C:/safe/file.txt` | **REJECTED** | Drive-qualified path rejected |
| `""` | **REJECTED** | Empty path rejected |
| `safe/bad\x00.txt` | **REJECTED** | Null byte rejected |
