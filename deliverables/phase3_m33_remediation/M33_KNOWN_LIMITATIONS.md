# M3.3 Known Limitations

1. **Simulated execution outcomes:** `DynamicGoalAuthorizationEngine.authorize_and_execute()` models authorization decisions and simulated execution outcomes; it does not invoke real external protected OS/network tools (real execution-boundary enforcement is tested in M3.2 and gateway suites).
2. **In-process scenario loop:** Cross-process persistence and revocation-vs-consumption races are validated separately in `test_m33_multiprocess_concurrent_revocation_and_consumption` and M3.1.
3. **Cross-framework parity:** Deferred to M3.4 (`custom`, `langgraph`, `crewai`, `autogen`).
4. **Ruff style:** Untouched/scenario-table lines contain `E501` line-length style warnings only.
5. **Environment skips unchanged:** Live Docker container execution (daemon unavailable) and Windows symlink test (`WinError 1314`).
