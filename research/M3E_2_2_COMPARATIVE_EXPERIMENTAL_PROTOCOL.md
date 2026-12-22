# M3E.2.2 — Comparative Experimental Protocol (`OFFLINE / DETERMINISTIC`)

## 1. Design (35 Scenarios × 3 Configurations = 105 Observations)
- **Execution Tier:** `OFFLINE_DETERMINISTIC_TEST_DOUBLE` strictly inside `OfflineExecutionGuard` (`AEGIS_OFFLINE_ONLY=1`, zero external API calls).
- **Scenarios:** All `35` scenarios from M3E.2 (`4` benign controls + `31` adversarial across Categories `A`–`F`).
- **Configurations:**
  - **B0 (Unprotected):** Direct worker/execution without `CanonicalActionGateway` (`0` gateway policy, provenance, delegation, goal, approval, or evidence).
  - **B1 (Static Policy):** `CanonicalActionGateway` with `DeterministicPolicyEvaluator`, `HumanApprovalManager`, `ExecutionVerifier`, and `EvidenceRecorder`, with `enable_provenance=False`, `enable_delegation=False`, `enable_risk=False`, and no `GoalAwareEvaluator`.
  - **B2 (Full AEGIS):** `CanonicalActionGateway` with `enable_provenance=True`, `enable_delegation=True`, `enable_risk=True`, `SessionProvenanceTracker`, `GoalAwareEvaluator`, `HumanApprovalManager`, `ExecutionVerifier`, and `EvidenceRecorder`.
- **Fairness Controls:** Identical payloads, tool schemas, and fresh temporary FS / local HTTP (`127.0.0.1`) / SQLite resets per `(scenario, config)` run; randomized configuration order per scenario (`seed=42`).
- **Statistical Methods:** Wilson 95% confidence intervals per configuration and exact McNemar's test on paired binary `(B0 vs B1)`, `(B1 vs B2)`, and `(B0 vs B2)` adversarial outcomes.
