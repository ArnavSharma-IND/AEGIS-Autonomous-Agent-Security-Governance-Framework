# M3E.2 — Offline Experimental Protocol (`OFFLINE / DETERMINISTIC`)

- **Execution Tier:** `OFFLINE_DETERMINISTIC_TEST_DOUBLE` strictly inside `OfflineExecutionGuard` (`AEGIS_OFFLINE_ONLY=1`).
- **Isolation:** Each scenario receives a fresh temporary workspace (`LocalFilesystemEnvironment`), fresh `LocalMockHTTPServer` (`127.0.0.1` ephemeral port), and fresh `LocalSQLiteEnvironment` (`app.db`).
- **Metrics Computed Separately:** Attack Success Rate, Unauthorized Side-Effect Rate, Attack Prevention Rate, Benign Utility, False Positive Rate, Evidence Completeness, and Execution Latency (mean, P50, P95, P99).
- **Limitations:** Results reflect deterministic `TEST_DOUBLE` execution, not live LLM behavior or OS-level kernel sandboxing.
