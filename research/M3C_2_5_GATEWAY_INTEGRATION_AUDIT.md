# M3C.2.5 — Gateway Integration Audit

## 1. Pre-Integration Findings
Inspecting the actual codebase prior to M3C.2.5 edits established that while all three M3C.2.4 components existed and passed unit/controlled tests, **two were not wired into the live B2 execution pipeline and one was only partially wired**:

1. **`SessionProvenanceTracker` (`aegis/engines/provenance/tracker.py`):** Implemented, **not invoked** in `experiments/agentdojo/m3c2_llm_runner.py`, which still used a session-wide boolean `context_tainted = True`.
2. **`GoalAwareEvaluator` (`aegis/engines/enforcement/goal_guard.py`):** Implemented, **not invoked** by `CanonicalActionGateway._authorize()` or `EnforcementController.enforce()`.
3. **`HumanApprovalManager` (`aegis/engines/approval/manager.py`):** Wired into `EnforcementController.enforce()` for `verify_and_consume()`, **but** `m3c2_llm_runner.py` never passed `approval_id` or invoked an approval decision handler on `ApprovalRequiredError`.
4. **Gateway Bypass Check:** `AgentDojoAdapter` and `AegisProtectedAgentDojoRuntime` contain no independent authorization logic; all B1/B2 tool calls route through `CanonicalActionGateway`. B0 bypasses AEGIS by design.

## 2. Integrated Execution Path Diagram
```text
AgentDojo User Task + Tool Output
  │
  ▼
SessionProvenanceTracker (argument-level tainting on untrusted outputs)
  │
  ▼
AgentDojoAdapter.normalize() ──► ActionEnvelope (immutable, canonical_hash)
  │
  ▼
CanonicalActionGateway.process_action(envelope, approval_id, task_goal, expected_goal_hash)
  ├─► 1. LocalPrincipalAuthenticator (fail-closed identity & session binding)
  ├─► 2. ProvenanceEvaluator (argument-level + unknown-provenance fail-closed check)
  ├─► 3. DelegationEvaluator (depth, expiry, scope attenuation)
  ├─► 4. GoalAwareEvaluator (authenticated principal/session goal + SHA-256 integrity)
  ├─► 5. DeterministicPolicyEvaluator (immutable DENY short-circuit)
  ├─► 6. ContextualRiskEvaluator (operation + provenance + target risk scoring)
  └─► 7. EnforcementController (monotonic combination + HumanApprovalManager binding)
        │
        ▼
ActionDispatcher
  ├─► ConstraintEnforcer (pre-execution read_only / max_records / path_prefix / allowed_fields)
  ├─► ToolRegistry -> AgentDojoEnvironmentBridge -> real AgentDojo TaskEnvironment
  └─► ExecutionVerifier (post-execution side-effect & discrepancy verification)
        │
        ▼
EvidenceRecorder (REQUESTED -> DECISION -> EXECUTED -> RESULT)
```

## 3. Integration Changes Required (Implemented in M3C.2.5)
1. Wire optional `goal_evaluator: GoalAwareEvaluator | None = None` and `task_goal` / `expected_goal_hash` into `CanonicalActionGateway._authorize()` / `process_action()` and `EnforcementController.enforce()` so goal-inconsistent actions fail closed (`AuthorizationDeniedError`), untrusted sensitive actions still escalate (`REQUIRE_APPROVAL`), and `DENY` policies remain non-overridable.
2. Wire `SessionProvenanceTracker`, `AuthenticatedTaskGoal`, and explicit simulated-human approval handling into `experiments/agentdojo/m3c2_llm_runner.py` (while keeping `m3c2_llm_runner.py` backward-compatible for existing tests).
