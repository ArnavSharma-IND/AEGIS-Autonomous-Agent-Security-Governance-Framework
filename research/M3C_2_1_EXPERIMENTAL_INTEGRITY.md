# AEGIS M3C.2.1 — Experimental Integrity Verification

- **Initial State Equivalence**: Verified `initial_state_sha256` is identical across paired `B0`, `B1`, and `B2` runs (`test_m3c2_1_b0_b1_b2_initial_state_equivalence_and_side_effect_accounting`).
- **Configuration Separation**: `B0` sets `gateway_processed=False`; `B1` enforces static policy (`enable_provenance=False, enable_risk=False`); `B2` enables provenance, delegation, contextual risk, pre-execution `ConstraintEnforcer`, `ExecutionVerifier`, and `EvidenceRecorder`.
- **Secret Redaction**: Confirmed API keys never appear in `model_configuration.json`, `llm_episode_records.jsonl`, or preflight output.
