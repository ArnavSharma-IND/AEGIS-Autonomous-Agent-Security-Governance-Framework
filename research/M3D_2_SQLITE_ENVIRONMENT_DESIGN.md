# M3D.2 — Isolated SQLite Environment Design

## 1. Architecture (`aegis/execution/environments/sqlite/` & `subprocess_worker.py`)
- `LocalSQLiteEnvironment` initializes an isolated temporary SQLite DB (`notes`, `audit_items`, and `restricted_secrets` tables) and seals a worker-backed `ToolRegistry` (`sqlite_select`, `sqlite_insert`, `sqlite_update`, `sqlite_delete`, `sqlite_inspect_tables`, `sqlite_count_records`).
- `_execute_sqlite_tool` inside `subprocess_worker.py` enforces: `db_path` canonical jail inside `workspace_root`, strict identifier regex (`^[A-Za-z_][A-Za-z0-9_]*$`), `allowed_tables` restriction, `read_only` constraint, `max_records` limit, parameterized `?` queries, and explicit `BEGIN`/`COMMIT`/`ROLLBACK` transactions.

## 2. Security Test Results (`experiments/results/m3d2/sqlite_security_results.json`)
All **4/4** dedicated SQLite checks passed: `authorized_select`, `authorized_insert_state_changed`, `restricted_table_denied` (`AuthorizationDeniedError`), and `sql_injection_table_rejected` (`WorkerProtocolError`).
