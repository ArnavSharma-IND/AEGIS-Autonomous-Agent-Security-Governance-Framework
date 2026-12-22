# M3D.2 — Cross-Environment Execution Contract

## 1. Canonical Contract Across FS, HTTP, and SQLite
Every tool invocation across **Filesystem**, **HTTP**, and **SQLite** passes through `BaseAgentAdapter.normalize()` -> `CanonicalActionGateway` -> `ActionDispatcher` -> sealed `ToolRegistry` -> `SubprocessWorkerLauncher` (HMAC-SHA256 over anonymous pipe) -> `ExecutionVerifier` -> `EvidenceRecorder`, emitting consistent metadata:
- `action_id`, `execution_id`, `principal_id`, `session_id`
- `tool_name`, `canonical_target` (`resource`), `requested_operation`
- `authorization_decision` (`ALLOW`, `CONSTRAIN`, `REQUIRE_APPROVAL`, `DENY`), `constraint_metadata`
- `worker_launch_id`, `worker_auth_result`
- `execution_status`, `verification_result`, `evidence_reference` (`trace_id` in `EvidenceStore`)

## 2. Central Authorization Invariant
Adapters (`Custom`, `LangGraph`, `CrewAI`, `AutoGen`) and environments (`FS`, `HTTP`, `SQLite`) never make independent authorization decisions; `CanonicalActionGateway` remains the sole authorization authority.
