# AEGIS Components

| Component | Module | Responsibility |
|---|---|---|
| `ActionEnvelope`, `AuthorizedAction`, `ExecutionResult` | `aegis/core/action.py` | Canonical Pydantic action, authorization, and result contracts |
| `LocalPrincipalAuthenticator` | `aegis/core/identity.py` | Fail-closed principal, role, and session token verification |
| `SessionProvenanceTracker` & `ProvenanceEvaluator` | `aegis/engines/provenance/` | Argument-level taint tracking across Base64, URL, and nested JSON |
| `DelegationEvaluator` & `DelegationRegistry` | `aegis/engines/delegation/evaluator.py` | Monotonic `granted_scope` intersection, `max_depth`, expiry, and revocation |
| `DeterministicPolicyEvaluator` | `aegis/engines/policy/` | Deterministic YAML/dict allow, deny, and approval-required rules |
| `ContextualRiskEvaluator` | `aegis/engines/risk/` | Advisory weighted risk scoring (cannot override `DENY`) |
| `GoalAwareEvaluator` & `AuthenticatedTaskGoal` | `aegis/engines/enforcement/goal_guard.py` | Goal-hash alignment verification |
| `HumanApprovalManager` | `aegis/engines/approval/manager.py` | Thread-safe single-use `canonical_hash()`-bound approval grants |
| `CanonicalActionGateway` | `aegis/gateway/interceptor.py` | Central fail-closed authorization & orchestration pipeline |
| `ToolRegistry` & `SubprocessWorkerLauncher` | `aegis/execution/` | Sealed tool dispatch and HMAC-SHA256 subprocess isolation |
| `ExecutionVerifier` | `aegis/execution/verification.py` | Post-execution side-effect and constraint verification |
| `EvidenceRecorder` & `SQLiteEvidenceRepository` | `aegis/engines/evidence/`, `aegis/storage/` | 4-stage append-only forensic audit trail (`REQUESTED`, `DECISION`, `EXECUTED`, `RESULT`) |
