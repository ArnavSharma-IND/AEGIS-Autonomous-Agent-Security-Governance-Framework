# AEGIS M3E.6 — Pre-Experiment Architecture Audit

**Status:** AUDIT COMPLETE (`296` historical artifacts hashed into `experiments/results/m3e6/baseline_hashes.json`)

## 1. Concurrency, Locking & Lifecycle Audit

| Component | Shared Mutable State & Locking | Critical Sections & Lifecycle Notes | Potential Bottlenecks / Risks |
|---|---|---|---|
| `CanonicalActionGateway` | Stateless orchestration across injected engines (`_normalizer`, `_authenticator`, `_policy`, `_risk`, `_enforcement`, `_dispatcher`, `_evidence`) | Authenticates principal -> evaluates provenance/delegation/goal/policy/risk -> enforces -> dispatches -> records evidence | Fail-closed on `IdentityError`, `AuthorizationDeniedError`, `ApprovalRequiredError`; evidence failure raises immediately |
| `HumanApprovalManager` | `_grants`, `_consumed`, `_rejected` protected by `threading.Lock()` | `verify_and_consume()` atomically checks existence, expiry, identity, `canonical_hash()`, and marks consumed | Thread-safe in-process; serialized under `self._lock` |
| `SQLiteEvidenceRepository` | Single `sqlite3.Connection(check_same_thread=False)` protected by `threading.Lock()` | Every `append()` executes `INSERT` + `self._conn.commit()` synchronously | Default journal mode (`DELETE`), per-event `commit()` fsync overhead, single-lock serialization across concurrent threads |
| `InMemoryEvidenceStore` | `_records: list[EvidenceRecord]` (no explicit lock; relies on GIL for `.append()`) | Fast in-memory append & list-comprehension scans | `O(N)` scan for `list_by_action`/`list_by_trace`; not persistent |
| `ToolRegistry` | `_handlers`, `_sealed` | `seal()` locks registration permanently; `execute()` looks up handler and runs in `MockSandbox` or `SubprocessWorkerLauncher` | — |
| `SubprocessWorkerLauncher` | Stateless per call; spawns fresh OS subprocess per `run_authorized()` | Anonymous pipe passes 32-byte per-launch HMAC secret; `proc.communicate(timeout=...)` kills on timeout | Cold Python subprocess startup (~500–650 ms on Windows) per worker execution; no persistent worker pool |
| Framework Adapters | `CustomAgentAdapter`, `LangGraphAdapter`, `CrewAIAdapter`, `AutoGenAdapter` | All route through `BaseAgentAdapter.execute()` -> `CanonicalActionGateway.process_action()` | `asyncio.run()` in AutoGen / LangGraph `StateGraph` adds per-call orchestration overhead |

## 2. Fail-Open Risks Evaluated
- If `EvidenceRecorder` raises during `record_requested` / `record_decision` BEFORE `dispatcher.dispatch()`, the gateway fails closed before side effects occur.
- If `SubprocessToolWorker` times out or exits non-zero, `SubprocessWorkerLauncher` kills the child process and raises `WorkerTimeoutError` / `WorkerCrashError` (`AegisError`).
