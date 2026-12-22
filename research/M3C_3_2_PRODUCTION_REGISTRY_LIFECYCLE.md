# M3C.3.2 — Production ToolRegistry Lifecycle Audit

## 1. Initial Production Audit Finding
Inspecting every `ToolRegistry(...)` construction site revealed that prior to M3C.3.2, `AgentDojoEnvironmentBridge.build_tool_registry()` (`aegis/adapters/agentdojo/environment_bridge.py`) and `create_isolated_environment()` (`benchmarks/runner/environment.py`) registered tools **without** calling `registry.seal()`.

## 2. Production Sealing Enforcement
- `AgentDojoEnvironmentBridge.build_tool_registry(sandbox, *, seal=True)` now invokes `registry.seal()` immediately after registering all AgentDojo suite tools.
- `create_isolated_environment()` now invokes `registry.seal()` after optional `simulate_discrepancy` setup (`allow_replace=True` pre-seal).

## 3. Lifecycle Verification (`production_registry_lifecycle_audit.json`, `registry_sealing_results.json`)
- `agentdojo_bridge_sealed`: `true`
- `agentdojo_post_seal_replacement_blocked`: `true` (`ExecutionBoundaryError`)
- `benchmark_clean_sealed`: `true`
- `benchmark_discrepancy_setup_sealed`: `true`
- `sync_async_consistent`: `true` (`execute` == `execute_async`)
- `concurrent_post_seal_replace_all_blocked`: `true` (4-thread post-seal race)

## 4. In-Process Integrity vs. Process Isolation
`ToolRegistry` locking (`threading.RLock`) and `types.MappingProxyType` sealing enforce in-process API and snapshot integrity. They do **not** protect against arbitrary malicious Python code running with unrestricted memory access in the same OS process; true memory/syscall isolation requires a separate OS process, container, or RPC execution boundary.
