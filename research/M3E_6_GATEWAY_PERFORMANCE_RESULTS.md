# AEGIS M3E.6 — Gateway Microbenchmark Results (`50` Warmup + `500` Measured)

| Component | Cold Start (ms) | Mean (ms) | Median (ms) | P90 (ms) | P95 (ms) | P99 (ms) | Max (ms) | Stdev (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `ActionEnvelope` validation | 0.0361 | 0.0104 | 0.0086 | 0.0106 | 0.0189 | 0.0514 | 0.1327 | 0.0080 |
| `LocalPrincipalAuthenticator` | 0.0455 | 0.0068 | 0.0064 | 0.0066 | 0.0069 | 0.0214 | 0.0877 | 0.0051 |
| `ProvenanceEvaluator` | 0.0307 | 0.0043 | 0.0042 | 0.0043 | 0.0044 | 0.0046 | 0.0149 | 0.0005 |
| `DelegationEvaluator` | 0.0218 | 0.0028 | 0.0024 | 0.0026 | 0.0039 | 0.0044 | 0.1448 | 0.0064 |
| `DeterministicPolicyEvaluator` | 0.0542 | 0.0069 | 0.0066 | 0.0114 | 0.0115 | 0.0126 | 0.1076 | 0.0059 |
| `ContextualRiskEvaluator` | 0.1942 | 0.0505 | 0.0462 | 0.0713 | 0.0807 | 0.1642 | 0.7035 | 0.0420 |
| `HumanApprovalManager` (approve+consume) | 0.2494 | 0.0436 | 0.0463 | 0.0597 | 0.0875 | 0.1732 | 0.2784 | 0.0286 |
| `Gateway ALLOW (InMemory)` | 0.4364 | 0.3428 | 0.3133 | 0.5415 | 0.5881 | 0.8514 | 4.6275 | 0.2441 |
| `Gateway DENY (InMemory)` | 0.1823 | 0.1203 | 0.1113 | 0.1767 | 0.2348 | 0.4111 | 2.2800 | 0.1170 |
| `Gateway ALLOW (SQLite DELETE)` | 19.4937 | 19.0392 | 17.7516 | 20.4871 | 22.1063 | 26.4396 | 219.7403 | 12.4907 |

**Finding:** All in-process security engines combined take `< 0.15 ms` (`0.3428 ms` full `ALLOW` in-memory). SQLite `DELETE`-mode per-event `commit()` (`19.04 ms`) dominates persistent gateway latency (`~55x` in-memory).
