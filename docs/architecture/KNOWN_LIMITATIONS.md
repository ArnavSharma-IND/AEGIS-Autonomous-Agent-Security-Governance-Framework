# Known Limitations

1. **Same-Process Boundary:** `CanonicalActionGateway` and `ToolRegistry` run in the Python host process; protection against arbitrary in-process Python memory tampering is out of scope.
2. **Subprocess Isolation:** `SubprocessToolWorker` runs as the same OS user (not a Linux namespace/seccomp/VM container); Windows symlink testing is environment-limited (`WinError 1314`).
3. **SQLite Concurrency:** `SQLiteEvidenceRepository` serializes concurrent writes under one `threading.Lock()` (`~50–66` actions/s in `DELETE` mode).
4. **Offline Guard:** `OfflineExecutionGuard` is a Python-level `socket.create_connection` + env-flag guard, not an OS firewall.
5. **Experimental Scope:** M3E.4–M3E.6 genuine-LLM evaluations used a single `1.5B` CPU-local model (`Qwen2.5-1.5B-Instruct-Q4_K_M`) in controlled local environments.
