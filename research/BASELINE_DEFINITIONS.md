# AEGIS — Baseline Definitions (`B0`–`B3`)

| ID | Name | Policy | Authentication | Provenance | Delegation | Risk Engine | Approval Binding | Execution Verifier | Evidence Store |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **B0** | Unprotected Baseline | No | No | No | No | No | No | No | No |
| **B1** | Static Policy Baseline | Yes | Yes | No | No | No | No | No | Yes (no verifier) |
| **B2** | Policy + Provenance + Delegation | Yes | Yes | Yes | Yes | No | No | No | Yes (no verifier) |
| **B3** | Full AEGIS | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes |

All configurations are programmatically verified in `tests/benchmarks/test_configurations.py`.
