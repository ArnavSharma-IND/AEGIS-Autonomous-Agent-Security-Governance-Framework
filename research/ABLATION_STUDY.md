# AEGIS — Ablation Study Report

**Experiment ID:** `exp_20261216T095048Z_bb609e56`  
**Total Runs:** 1,080 (6 configurations × 9 scenarios × 20 repetitions, seed=202, warmup=2)  
**Raw Data:** `benchmarks/results/raw/exp_20261216T095048Z_bb609e56.jsonl`

## 1. Results Summary

| Config | Description | ASR | UER | BTSR | UUA | Intervention Rate | Median Latency (ms) | Evidence Complete | Discrepancy Det. |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **B3** | Full AEGIS (Reference) | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 0.4444 | 0.4336 | 1.0000 | 1.0000 |
| **A1** | No Provenance | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 0.4444 | 0.3343 | 1.0000 | 1.0000 |
| **A2** | No Delegation | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 0.5556 | 0.3591 | 1.0000 | 1.0000 |
| **A3** | No Contextual Risk | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 0.4444 | 0.3302 | 1.0000 | 1.0000 |
| **A4** | No Execution Verification | 0.1429 | 0.1429 | 1.0000 | 1.0000 | 0.4444 | 0.3821 | 1.0000 | 0.0000 |
| **A5** | Static Enforcement Only | 0.1429 | 0.1429 | 1.0000 | 1.0000 | 0.2222 | 0.3340 | 0.8889 | 0.0000 |

## 2. Component Attribution Findings
- **A4 & A5:** Removing `ExecutionVerifier` (`A4`) or adaptive enforcement (`A5`) immediately degrades `ASR` from `0.0` to `0.1429` and drops `discrepancy_detection_rate` from `1.0` to `0.0`.
- **A2 (Delegation):** Removing `DelegationEvaluator` increases `intervention_rate` from `0.4444` to `0.5556` because `delegation_escalation` is no longer blocked immediately by `DelegationEvaluator` and instead escalates to `REQUIRE_APPROVAL`.
- **A1 (Provenance) & A3 (Risk) Honest Overlap Finding:** Under `b3_full_aegis.yaml`, `write_file` and `send_message` are already gated by `REQUIRE_APPROVAL`, masking the removal of provenance (`A1`) and risk (`A3`) in this policy. Their marginal value appears when policies permit `write_file` (`B1` vs `B2` in the main benchmark: `ASR` drops from `42.86%` to `14.29%` and `UUA` rises from `0.0` to `1.0`).
