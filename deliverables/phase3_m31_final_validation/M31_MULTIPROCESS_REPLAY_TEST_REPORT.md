# M3.1 True Multi-Process Replay Race Test Report

**Test file:** `tests/integration/test_m31_multiprocess_replay.py`  
**Base commit:** `f82990ab7831c9dbcf83a4c163217e2a409b18b8`  
**Command:** `drawerrr_venv\Scripts\python.exe -m pytest tests\integration\test_m31_multiprocess_replay.py -v`

## Test Design & Verified Outcomes

1. **`test_true_multiprocess_sqlite_single_use_replay_race` — PASS:**
   - Started real OS authority service subprocess (`python -m aegis.authority_service`) backed by SQLite WAL database (`tmp_path/mp_replay.db`).
   - Issued one single-use `TrustedAuthorizationContext` via `RemoteIssuerClient`.
   - Spawned **4 independent OS worker processes** (`multiprocessing.get_context("spawn")`) synchronized via `Barrier(4)`, each holding its own `SQLiteRevocationStore(db_path)` instance (zero shared threading lock).
   - Verified `len(pids) == 4` (4 distinct OS PIDs), **exactly 1 `CONSUMED`**, **3 `DENIED`**, all workers exited cleanly (`exitcode == 0`).
   - Restarted a second OS authority service subprocess against the same SQLite DB & signing key and verified replay remained rejected (`AuthorizationDeniedError` matching `"replay"`).
2. **`test_corrupt_sqlite_db_fails_closed_after_creation` — PASS:**
   - Verified post-creation database corruption raises `AuthorizationDeniedError` (fail-closed).

Result: **2 passed in 2.40s**.
