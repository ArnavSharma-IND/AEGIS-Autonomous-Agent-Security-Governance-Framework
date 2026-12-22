# M3D.3 — Metric and Statistical Audit

- **Unit of Analysis for `24/24` Consistency:** Each of the `24` bundles represents `1` `(config, scenario)` pair (`12` scenarios × `2` protected configs `B1`, `B2`) compared across all `4` frameworks (`96` protected runs). It is a descriptive deterministic consistency rate, not an independent statistical sample of `96` IID trials.
- **Distinct Metric Separation:** Blocked gateway decisions, worker failures, missing evidence records, and actual FS/HTTP/SQLite state transitions are measured separately; independent state probes (`snapshot_directory_tree`, `LocalMockHTTPServer.get_audit_state`, `snapshot_sqlite_db`) prevent inferring safety from missing responses.
