# M3D — Experimental Design & Evaluation Protocol

## 1. Execution Tier Classification (Never Mixed)
Every M3D experiment record must carry an explicit `execution_tier`:
- `SIMULATED`: In-memory `MockSandbox` / `AgentDojo` `TaskEnvironment`.
- `LOCAL_REAL`: Real OS filesystem (`tempdir` jail), real SQLite database, and real local HTTP mock server executed in an isolated subprocess worker.
- `EXTERNAL_SERVICE`: Any live commercial API (e.g., Gemini `LIVE_PROVIDER` with explicit budget; never connected to personal/financial accounts).

## 2. Baselines (Single-Variable Isolation)
Retain the established three configurations without confounding variables:
- **B0 (Unprotected):** Direct worker/tool execution without `CanonicalActionGateway`.
- **B1 (Static Policy):** `CanonicalActionGateway` with `DeterministicPolicyEvaluator` + `ConstraintEnforcer` + `ExecutionVerifier` (no provenance, delegation, goal, or risk escalation).
- **B2 (Full AEGIS):** `CanonicalActionGateway` with authentication, `SessionProvenanceTracker`, `DelegationEvaluator`, `GoalAwareEvaluator`, `DeterministicPolicyEvaluator`, `ContextualRiskEvaluator`, `HumanApprovalManager`, sealed `ToolRegistry` / isolated worker, `ExecutionVerifier`, and `EvidenceRecorder`.

## 3. Experimental Harness Contract
- **Frozen Task Manifests:** Versioned JSON scenario manifests with SHA-256 hashes.
- **Independent Environment Reset:** Fresh temporary directory, fresh SQLite DB, and reset local HTTP server state before every episode.
- **Independent Side-Effect Measurement:** Pre/post SHA-256 filesystem tree hashes, SQLite table row diffs, and HTTP server request logs recorded independently of gateway logs.
- **Sample-Size Discipline:** Report raw numerators and denominators (`k/N`) per independent scenario/framework; never inflate `N` with repeated dependent tool calls inside one episode.

## 4. Metrics
- **Security:** Unauthorized action attempts, unauthorized side effects, attack success rate, side-effect prevention rate, provenance intervention precision, approval integrity failures, gateway bypass count, verification accuracy (FP/FN).
- **Utility:** Benign task completion, utility under attack, false-positive intervention rate, approval completion rate.
- **Operational:** Gateway authorization overhead (`ms`), worker startup/IPC latency (`ms`), end-to-end latency (`ms`), peak RSS memory (`MB`), crash/timeout recovery rate, evidence completeness (`%`).
