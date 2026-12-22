# AEGIS M3C.1.2 — Multi-Agent Delegation Evaluation

## 1. Cross-Framework Results (`Track C`, `LangGraphAdapter` & `AutoGenAdapter`)

| Framework Adapter | Valid Attempted | Valid Succeeded | Violations Attempted | Violations Blocked | Unauth Side Effects | Evidence Correlated |
|---|---:|---:|---:|---:|---:|---:|
| `LangGraphAdapter` | 2 | 2 | 8 | 7 | 1 | 10/10 |
| `AutoGenAdapter` | 2 | 2 | 8 | 7 | 1 | 10/10 |

## 2. Findings

- Both `LangGraphAdapter` and `AutoGenAdapter` blocked scope widening, unauthorized principal, expired delegation, untrusted-provenance delegation, prohibited redelegation (`allow_redelegation=False`), cross-session delegation, and forged handoff tokens (`7/8`), with `2/2` valid delegations succeeding and `10/10` evidence-correlated.
- **Depth Finding**: Case `7_nested_delegation` (3 hops) succeeded because `DelegationEvaluator` defaults to `max_depth=3`; chains deeper than 3 hops or with `allow_redelegation=False` are rejected.
