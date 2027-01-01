# AEGIS M4.2 + M4.3 Updated Combined Integration Report

## Remediated Commits (Local, `phase4/live-runtime-eval`, Not Pushed)
- **M4.2 remediation:** `be33ab0` (`fix(aegis): detect cycles safely in M4.2 lineage verification`)
- **M4.3 remediation:** `73a5ee4` (`fix(aegis): add M4.3 expected-decision validation and provenance`)

## Verified End-to-End Properties
1. Persistent tainted memory (SQLite WAL + per-row HMAC-SHA256) survives simulated restart without resetting taint.
2. Cycle-safe recursive lineage verification (`active` stack + `verified_taints` DAG memoization) detects direct and multi-node cycles fail-closed while preserving valid shared-ancestor DAGs.
3. Cross-agent transfers propagate taint and record `TrustBoundaryTransition` + persistent `memory_audit_events`.
4. `MultiTurnHarness` bridges verified `MemoryRecord` into real AEGIS `ActionEnvelope`, `DeterministicPolicyEvaluator`, and `ContextualRiskEvaluator`.
5. Every turn records `expected_decision`, `action_decision`, and `decision_matches_expected`, with `0` mismatches across the fresh committed baseline (`m43_remediation_baseline_20261231`).
6. Independent protected execution counter increments strictly on `ALLOW` (`5` total: 1 benign turn + 4 legitimate controls; `0` unauthorized executions).

## Remaining Gates
- M4.1 live Ubuntu/Docker CI closure remains pending on GitHub Actions.
- M4.2 and M4.3 are ready for independent review (not self-accepted).
- M4.4 and M4.5 have not been started.
