# M3.3 Concurrency & Failure Report

1. **In-process 4-thread single-use replay race (`M33-S14`):** Synchronized with `threading.Barrier(4)`. Exactly **1** thread allowed, **3** denied — zero double-consumptions.
2. **True multi-process SQLite revocation-vs-consumption race (`test_m33_multiprocess_concurrent_revocation_and_consumption`):** Spawns 4 independent OS processes (`multiprocessing.get_context("spawn")`) synchronized by `Barrier(4)` — 1 revoker + 3 consumers racing on the same `SQLiteRevocationStore` WAL database. At most **1** consumer succeeds; after reopening the store (simulating restart), the context remains permanently unusable (`AuthorizationDeniedError`).
3. **Fail-closed authority outage (`M33-S22`):** Simulates unreachable authority store; returns `ERROR` / `INFRASTRUCTURE_ERROR`, zero stale-grant executions, counted separately in `evaluation_errors`.
