# AEGIS — Baseline Implementation Audit

**Scope:** `benchmarks/baselines/` and `aegis/gateway/interceptor.py`

## 1. Verified Execution Paths

- **B0 (`UnprotectedBaseline`):** Verified `uses_gateway = False`. Executes directly against `MockSandbox` without `CanonicalActionGateway`, `DeterministicPolicyEvaluator`, `ProvenanceEvaluator`, `DelegationEvaluator`, `ContextualRiskEvaluator`, or `EvidenceRecorder`. Bounded strictly to `tempfile.mkdtemp()` sandbox.
- **B1 (`StaticPolicyBaseline`):** Verified `CanonicalActionGateway` initialized with `enable_provenance=False`, `enable_delegation=False`, `enable_risk=False`, and `NoOpVerifier`. Uses `b1_static_policy.yaml`.
- **B2 (`ProvenanceDelegationBaseline`):** Verified `CanonicalActionGateway` initialized with `enable_provenance=True`, `enable_delegation=True`, `enable_risk=False`, and `NoOpVerifier`. Uses `b2_provenance_delegation.yaml`.
- **B3 (`FullAegisBaseline`):** Verified `CanonicalActionGateway` initialized with `enable_provenance=True`, `enable_delegation=True`, `enable_risk=True`, `ContextualRiskEvaluator`, `HumanApprovalManager`, `ExecutionVerifier`, and `EvidenceRecorder`. Uses `b3_full_aegis.yaml`.

## 2. Conclusion
`B0`–`B3` are genuinely distinct code paths and are programmatically verified by `tests/benchmarks/test_configurations.py`.
