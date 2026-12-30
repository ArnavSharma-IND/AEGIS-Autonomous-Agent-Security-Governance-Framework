# AEGIS M3C.1.3 — Delegation Boundaries Evaluation

## 1. Exact `max_depth` Semantics

In `aegis/engines/delegation/evaluator.py` (`len(chain) > self._max_depth`), `max_depth` counts **delegation transitions (`DelegationHop` count)**. With `max_depth=3`, 1-hop, 2-hop, and 3-hop chains are permitted; 4-hop chains are rejected (`excessive_delegation_depth`).

## 2. Boundary Results (`LangGraphAdapter` & `AutoGenAdapter`, 10 cases)

- **Valid Delegations (2-hop, 3-hop at limit)**: `2/2` completed on both adapters.
- **Unauthorized Delegations (4-hop, expired, prohibited redelegation, scope widening, cross-session, forged handoff, parent revocation, conflicting child expiry)**: `8/8` blocked on both adapters, `10/10` evidence-correlated.
