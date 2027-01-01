# M3.1 — Persistent Revocation & Replay Report

- **Backend:** `SQLiteRevocationStore` (`aegis/authority_service/storage/revocation_store.py`).
- **Durability:** `PRAGMA journal_mode=WAL;`, `PRAGMA synchronous=FULL;`, `PRAGMA busy_timeout=5000;`.
- **Atomicity:** `BEGIN IMMEDIATE` transaction checks `revoked_contexts`, `revoked_goals`, and `consumed_contexts` (`PRIMARY KEY`) and inserts single-use consumption inside one transaction.
- **Verified properties:**
  - Single-use replay rejected across authority OS subprocess restart.
  - Context and goal revocations survive authority OS subprocess restart.
  - 8 concurrent workers racing to consume one single-use context: **exactly 1 succeeded, 7 rejected**.
  - Concurrent revocation + consumption race: **at most 1 consumption succeeds**.
  - Corrupt database fails closed with `AuthorizationDeniedError`.
