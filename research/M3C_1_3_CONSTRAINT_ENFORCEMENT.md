# AEGIS M3C.1.3 — Constraint Enforcement Audit

| `PolicyConstraint` Field | Where Created | Where Checked / Enforced | Audit Classification |
|---|---|---|---|
| `max_records` | `PolicyEvaluator` / `EnforcementController` | `ToolRegistry` & `ExecutionVerifier.verify()` | **Enforced** |
| `read_only` | `EnforcementController` (`classify_action`) | `AgentDojoEnvironmentBridge`, `ToolRegistry`, `ExecutionVerifier.verify()` | **Enforced** |
| `path_prefix` | `PolicyEvaluator` / `PolicyConstraint` | `ExecutionVerifier.verify()` (added in M3C.1.3) | **Enforced** |
| `allowed_fields` | `PolicyEvaluator` / `PolicyConstraint` | `ExecutionVerifier.verify()` (added in M3C.1.3) | **Enforced** |
| `custom_bounds` | `PolicyConstraint` | Tool-specific only | **Metadata-only unless tool-handled** |
