# M3D.2 — Pre-Implementation Audit

## 1. Preserved Historical Baseline
All `225` prior experiment artifacts in `experiments/results/` (M3A–M3D.1.2) were hashed into `experiments/results/m3d2/baseline_hashes.json`.

## 2. Reusable Components & Execution-Path Coverage
- **Adapters (`aegis/adapters/`):** `CustomAgentAdapter`, `LangGraphAdapter` (`create_aegis_tool_node` + `StateGraph`), `CrewAIAdapter` (`create_aegis_crewai_tool`), and `AutoGenAdapter` (`create_aegis_autogen_tool`) all route through `CanonicalActionGateway` without independent authorization logic.
- **Worker Boundary (`aegis/execution/worker/`):** `SubprocessWorkerLauncher` + `subprocess_worker.py` enforce per-launch HMAC-SHA256 over anonymous pipe, env scrubbing, canonical FS jail, and loopback-only HTTP.
- **Environments:** `LocalFilesystemEnvironment` and `LocalHTTPEnvironment` exist; **SQLite** (`aegis/execution/environments/sqlite/`) must be added for M3D.2.

## 3. Modifications Required
1. Add `aegis/execution/environments/sqlite/` and parameterized SQLite executors (`sqlite_select`, `sqlite_insert`, `sqlite_update`, `sqlite_delete`, `sqlite_inspect_tables`, `sqlite_count_records`) inside `subprocess_worker.py` with `allowed_tables`, `db_path` jail inside `workspace_root`, and `max_records` enforcement.
2. Build `experiments/m3d2_cross_framework_eval.py` exercising all **4 frameworks × 3 environments × 3 configurations (36 cells)** with real framework invocations (`StateGraph`, `CrewAI Tool`, `AutoGen FunctionTool`, `CustomAgentAdapter`).
3. Ensure equivalent initial temporary FS, local HTTP server, and SQLite DB state across B0, B1, and B2.
