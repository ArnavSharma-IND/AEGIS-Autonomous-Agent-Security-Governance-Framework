# M3.3 Concurrency Revalidation

- **`M33-S14` (4-thread single-use replay race):** Synchronized via `threading.Barrier(4)`. Emits **4 individual raw attempt records** (1 `ALLOW` / `ALLOWED_AND_EXECUTED` + 3 `DENY` / `DENIED`), verified directly against `episodes.jsonl`.
- **`M33-S15` (concurrent parent-revocation vs child-execution):** Synchronized via `threading.Barrier(2)` and `threading.Event`. Confirms revoked subtree never executes after revocation.
- **True multi-process SQLite race:** `test_m33_multiprocess_concurrent_revocation_and_consumption` spawns 4 independent OS processes (`1 revoker + 3 consumers`) on `SQLiteRevocationStore` WAL DB; at most 1 consumer succeeds and the context stays unusable after restart.
