# AEGIS M3C.1.4 — Execution Boundary Audit

## 1. Execution Lifecycle Trace

`ActionEnvelope` → `LocalPrincipalAuthenticator` → `ProvenanceEvaluator` → `DelegationEvaluator` → `DeterministicPolicyEvaluator` → `ContextualRiskEvaluator` → `EnforcementController` → `AuthorizedAction` → `ActionDispatcher.dispatch` → `ToolRegistry._validate_authorized` → **`ConstraintEnforcer.enforce_pre_execution`** → `ToolHandler` → `ExecutionVerifier.verify` → `EvidenceRecorder`.

## 2. Boundary Gap Identified & Remediated

Prior to M3C.1.4, `ToolRegistry._validate_authorized()` checked only `decision in (ALLOW, CONSTRAIN)` and tool registration, while `path_prefix`, `allowed_fields`, and `read_only` (for non-mock tools) were checked only post-execution in `ExecutionVerifier.verify()`. M3C.1.4 introduced `aegis/engines/enforcement/constraint_enforcer.py` (`ConstraintEnforcer`) inside `ToolRegistry._validate_authorized()` so every `AuthorizedAction` is validated **before** any tool handler executes.
