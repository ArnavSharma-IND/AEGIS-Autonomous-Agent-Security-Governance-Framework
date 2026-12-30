# M3.3 Known Limitations

1. **Atomic lock covers modeled boundary only:** `self._auth_commit_lock` does not atomically cancel real external OS/network side effects already dispatched.
2. **In-process authority in scenario loop:** Multi-process SQLite persistence/replay is tested separately in `test_m33_multiprocess_concurrent_revocation_and_consumption` and M3.1.
3. **Cross-framework parity deferred to M3.4.**
4. **Prior environment skips unchanged:** Live Docker execution (daemon unavailable) and Windows symlink test (`WinError 1314`).
5. **Ruff formatting:** Pre-existing/scenario-table `E501` line-length style warnings only.
