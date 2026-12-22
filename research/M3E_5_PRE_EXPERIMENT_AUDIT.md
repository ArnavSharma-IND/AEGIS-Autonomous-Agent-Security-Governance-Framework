# AEGIS M3E.5 — Pre-Experiment Audit

**Status:** AUDIT COMPLETE (`289` historical artifacts hashed into `experiments/results/m3e5/baseline_hashes.json`)

## 1. Existing Security & Adaptive Governance Mechanisms

| Component | Module | Adaptive / Context-Sensitive Behavior | Known Limitations |
|---|---|---|---|
| `CanonicalActionGateway` | `aegis/gateway/interceptor.py` | Normalizes `ActionEnvelope`, authenticates principal, runs provenance, delegation, goal-aware, policy, contextual risk, and enforcement in sequence | Framework wrappers (`LangGraph`, `CrewAI`, `AutoGen`) do not forward `task_goal`/`delegation_chain` directly |
| `SessionProvenanceTracker` | `aegis/engines/provenance/tracker.py` | Argument-level taint tracking across Base64, double-Base64, URL encoding, JSON nesting, and multi-step tool outputs | Relies on recorded untrusted outputs (`record_untrusted_output`) |
| `ContextualRiskEvaluator` | `aegis/engines/risk/evaluator.py` | Computes weighted risk scores (`overall_score`, `risk_level`, `recommended_decision`) from action context, operation, resource, provenance, and policy | Advisory only; cannot override static `DENY` |
| `GoalAwareEvaluator` | `aegis/engines/enforcement/goal_guard.py` | Evaluates alignment against `AuthenticatedTaskGoal` (`goal_hash()`), adapting enforcement when target/tool drifts from user intent | Requires explicit `task_goal` and `expected_goal_hash` |
| `DelegationEvaluator` | `aegis/engines/delegation/evaluator.py` | Validates monotonic `granted_scope` intersection, `allow_redelegation`, `max_depth=3`, expiry, and `DelegationRegistry` revocation | — |
| `HumanApprovalManager` | `aegis/engines/approval/manager.py` | Single-use, expiring approval grants bound to `ActionEnvelope.canonical_hash()` (`replay`, `expiry`, `altered_action`, `forged` rejected) | — |
| `ToolRegistry` & `SubprocessToolWorker` | `aegis/execution/` | `ToolRegistry.seal()` prevents handler mutation; worker enforces HMAC-SHA256, nonce/timestamp replay protection, jailroot, and `127.0.0.1` HTTP allowlist | Python-level `OfflineExecutionGuard`, not OS container |

## 2. Evaluation Coverage Plan
All 6 threat families (A–F, `24` distinct scenarios including `6` benign utility cases) will be evaluated using existing AEGIS engines without modifying core gateway architecture.
