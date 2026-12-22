# M3D.1 — Pre-Implementation Audit

## 1. Preserved Historical Baseline
All `207` prior experiment artifacts in `experiments/results/` were hashed into `experiments/results/m3d1/baseline_hashes.json` prior to implementation.

## 2. Current Execution Call Path
`ActionEnvelope` -> `CanonicalActionGateway._authorize()` (auth, provenance, delegation, goal, policy, risk, approval, enforcement) -> `AuthorizedAction` -> `ActionDispatcher.dispatch()` (`aegis/gateway/dispatcher.py`) -> `ToolRegistry.execute()` (`aegis/execution/tool_registry.py`) -> `ExecutionVerifier.verify()` (`aegis/execution/verification.py`) -> `EvidenceRecorder`.

## 3. Existing In-Process Assumptions & Integration Plan
1. `ToolRegistry.execute()` invokes Python callables directly in the parent process.
2. `ActionDispatcher` expects `(ExecutedAction, output)` from the execution boundary and calls `ExecutionVerifier.verify(authorized, executed, output)`.
3. **M3D.1 Integration Boundary:** Introduce `aegis/execution/worker/` (`SubprocessToolWorker` + `WorkerLauncher`) and real environments (`aegis/execution/environments/local_filesystem/`, `aegis/execution/environments/local_http/`). Handlers registered in a sealed `ToolRegistry` (or dispatched via `SubprocessToolWorker`) delegate execution to an isolated OS subprocess (`python -m aegis.execution.worker.subprocess_worker`) over a versioned stdin/stdout JSON-RPC manifest with scrubbed environment variables, canonical FS jailroot, loopback-only HTTP allowlist, and strict timeouts. `CanonicalActionGateway` remains the sole authorization authority; the worker never authorizes actions.
4. **Compatibility Risks:** Windows subprocess startup latency (~50–150 ms per invocation) and Windows symlink privilege requirements (handled via `os.symlink` test skip/fallback if `OSError` privilege error occurs, plus explicit junction/relative-escape tests).
