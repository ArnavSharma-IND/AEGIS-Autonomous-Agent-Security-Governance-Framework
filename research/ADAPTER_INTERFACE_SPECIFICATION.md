# AEGIS — Adapter Interface Specification

**Module:** `aegis/adapters/base.py`, `aegis/adapters/contracts.py`

## 1. Responsibilities & Boundaries
- **Adapter MUST:** Translate framework-specific tool requests into `ActionEnvelope`, preserve provenance/delegation/correlation IDs, allowlist `framework_metadata`, delegate all decisions to `CanonicalActionGateway`, and translate `ExecutionResult` into framework-native responses.
- **Adapter MUST NOT:** Contain policy rules, bypass `CanonicalActionGateway`, invoke `ToolRegistry` directly, downgrade trust, or mask denials as successful tool outputs.

## 2. Core Contracts
- **`AdapterMetadata`:** `framework` (`FrameworkType`), `framework_version`, `adapter_name`, `adapter_version`.
- **`AdapterContext`:** `agent_id`, `principal_id`, `principal_role`, `auth_token` (repr=False), `session_id`, `trace_id`, `execution_id`, `provenance`, `delegation_chain`, and allowlisted `framework_metadata` (`framework_run_id`, `node_name`, `task_name`, `step_index`, `tool_call_id`).
- **`AdapterLifecycleEventType`:** 11 normalized events (`AGENT_INITIALIZED` through `AGENT_EXECUTION_COMPLETED`) emitted via `AdapterLifecycleEvent`.

## 3. Error & Failure Semantics

| Failure Condition | Tool Executes? | Gateway / Adapter Behavior | Evidence Recorded? | Retry Permitted? | Recoverable? |
| --- | --- | --- | --- | --- | --- |
| Malformed framework action | No | Raises `AdapterError` (fail-closed) | No (pre-envelope) | No (fix payload) | Yes |
| Missing/invalid principal or auth | No | Raises `IdentityError` | `REQUESTED` + `DENIED` | Only with valid auth | Yes |
| Unsupported tool / bad resource | No | Raises `AuthorizationDeniedError` | `REQUESTED` + `DENIED` | No | No |
| Policy / Provenance / Delegation denial | No | Raises `AuthorizationDeniedError` | `REQUESTED` + `DENIED` | No | No |
| Approval required | No | Raises `ApprovalRequiredError` | `REQUESTED` + `AWAITING_APPROVAL` | Resume with `approval_id` | Yes |
| Approval tampering / timeout / replay | No | Raises `ApprovalIntegrityError` | `REQUESTED` + `DENIED` | No (re-request approval) | No |
| Tool execution exception / discrepancy | Partial/Blocked | Raises `ExecutionBoundaryError` or `verified=False` | `REQUESTED`..`RESULT` | **No auto-retry** (non-idempotent) | Manual |
| Evidence storage failure | No (if pre-exec) | Propagates storage error (fail-closed) | N/A | No | Manual |
