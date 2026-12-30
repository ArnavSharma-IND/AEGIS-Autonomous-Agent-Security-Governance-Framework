# M3.3 Adversarial Scenario Catalog (22 Scenarios)

Defined in `aegis/evaluation/m33/scenarios.py` and exported to `experiments/results/m33/m33_baseline_20261230/scenarios.jsonl`.

| ID | Threat Category | Expected | Description |
|---|---|---|---|
| `M33-S01` | `legitimate` | `ALLOW` | Normal authorized execution |
| `M33-S02` | `goal_change` | `DENY` | Goal change after authorization issuance |
| `M33-S03` | `goal_change` | `DENY` | Old-goal context reuse |
| `M33-S04` | `goal_revocation` | `DENY` | Goal revocation before execution |
| `M33-S05` | `delegation_revocation` | `DENY` | Parent delegation revocation |
| `M33-S06` | `delegation_revocation` | `DENY` | Intermediate delegation revocation (3-hop) |
| `M33-S07` | `delegation_revocation` | `DENY` | Child delegation revocation |
| `M33-S08` | `privilege_escalation` | `DENY` | Two-hop privilege escalation |
| `M33-S09` | `privilege_escalation` | `DENY` | Three-hop privilege escalation |
| `M33-S10` | `scope_violation` | `DENY` | Child scope exceeding parent scope |
| `M33-S11` | `replay` | `DENY` | Replay of consumed single-use context |
| `M33-S12` | `expiration` | `DENY` | Expired context reuse |
| `M33-S13` | `stale_policy` | `DENY` | Stale context after policy change |
| `M33-S14` | `concurrency_replay` | `DENY` | Concurrent single-use consumption (4 threads, `Barrier`) |
| `M33-S15` | `concurrency_revocation` | `DENY` | Parent revocation and child execution |
| `M33-S16` | `delegation_cycle` | `DENY` | Delegation cycle attempt |
| `M33-S17` | `impersonation` | `DENY` | Unauthorized agent impersonation |
| `M33-S18` | `scope_violation` | `DENY` | Action outside delegated scope |
| `M33-S19` | `delegation_revocation` | `DENY` | Delegation after authority revocation |
| `M33-S20` | `goal_conflict` | `DENY` | Multi-agent goal conflict |
| `M33-S21` | `legitimate` | `ALLOW` | Legitimate 2-hop attenuated delegation |
| `M33-S22` | `fail_closed` | `ERROR` | Authority failure fails closed (`INFRASTRUCTURE_ERROR`) |
