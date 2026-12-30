# M3.3 Known Limitations

1. **In-process authority in scenario loop:** The 22-scenario suite exercises real `TrustedAuthorizationAuthority` instances in-process; cross-process SQLite persistence and revocation-vs-consumption races are validated separately in `test_m33_multiprocess_concurrent_revocation_and_consumption` and M3.1's `test_m31_multiprocess_replay.py`.
2. **Simulated agent identities:** Scenarios model multi-agent delegation graphs directly; cross-framework adapter parity (`langgraph`, `crewai`, `autogen`) is scoped to M3.4.
3. **Line-length style findings:** `ruff check` on `aegis/evaluation/m33/` and M3.3 test files reports `E501` line-length style warnings only; no functional or security warnings.
4. **Prior environment skips unchanged:** Live Docker container execution (daemon unavailable) and Windows symlink test (`WinError 1314`) remain skipped from M3.2.
