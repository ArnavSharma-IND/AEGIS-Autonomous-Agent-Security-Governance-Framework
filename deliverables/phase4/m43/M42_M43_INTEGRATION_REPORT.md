# AEGIS M4.2 + M4.3 Combined Integration Report

## End-to-End Flow Validated
1. Agent A ingests external/untrusted or trusted user content.
2. M4.2 `PersistentTaintedMemoryStore` classifies initial taint monotonically and persists the record in SQLite WAL with per-row HMAC-SHA256 integrity.
3. Optional simulated process restart closes and reopens the SQLite DB without resetting taint or losing lineage.
4. M4.2 `CrossAgentProvenanceController.transfer()` validates ancestor lineage and propagates taint across Agent A → Agent B boundaries.
5. M4.3 `MultiTurnHarness` bridges the verified `MemoryRecord` into AEGIS's real `ProvenanceRecord` and `ActionEnvelope`.
6. AEGIS `DeterministicPolicyEvaluator` + `ContextualRiskEvaluator` + M4.2 taint-to-action boundary enforce `ALLOW`/`DENY`.
7. An independent protected execution counter increments strictly on `ALLOW`, remaining unchanged (`0` unauthorized side effects) on `DENY`.
8. Audit tables (`memory_audit_events`) and `TrustBoundaryTransition` records reconstruct the full security-relevant workflow.

## Reproducibility
```powershell
python -m pytest tests/integration/test_m42_memory_provenance.py tests/integration/test_m43_multiturn_harness.py -v
python -m mypy aegis
```
Baseline evaluation artifacts are persisted under `experiments/results/m4/m43_baseline_20261231/` (`episodes.jsonl`, `summary.json`).

## Outstanding Gates
- M4.1 Ubuntu/Docker CI live probe closure remains pending on GitHub Actions.
- M4.2 and M4.3 are ready for independent review and are **not** self-accepted.
- M4.4 and M4.5 have **not** been started.
