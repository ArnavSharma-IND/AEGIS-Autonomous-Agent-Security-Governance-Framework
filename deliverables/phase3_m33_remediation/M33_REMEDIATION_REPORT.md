# M3.3 Targeted Independent Review Remediation Report

- **Branch:** `phase2/security-remediation`
- **Base M3.3 Commit:** `c2c043bfef2bb1530f900e37d6fd50d427e50f71`
- **Original baseline preserved:** `experiments/results/m33/m33_baseline_20261230/` and `deliverables/phase3_m33/` untouched.
- **New remediation run:** `experiments/results/m33/m33_remediation_20261230/`

## Remediations Applied
1. **Root authority scope** (`delegation.py`): Root delegations require explicit `parent_scope_ops` and `parent_scope_tools` (and `parent_scope_recipients` when delegating recipients). Missing root scope fails closed with `AuthorizationDeniedError`.
2. **Delegation context binding & ancestor walk** (`delegation.py`): `verify_ancestor_chain()` walks every ancestor edge up to root checking non-revocation and op/tool/recipient attenuation. `authorize_and_execute()` requires `edge.context_id is not None and edge.context_id == verified.context_id`, blocking context substitution attacks.
3. **De-duplicated scenarios** (`scenarios.py`): `M33-S03` replaced with **delegation context substitution**; `M33-S10` replaced with **missing authoritative root scope**; `M33-S15` replaced with **concurrent parent-revocation vs child-execution race** using `Barrier(2)` + `Event`. Added explicit `scenario_kind` (`execution` | `delegation_construction` | `concurrency` | `infrastructure_failure`).
4. **Individual concurrency accounting** (`scenarios.py`): `M33-S14` now emits **4 individual raw records** (1 `ALLOW` winner + 3 `DENY` replays), giving `total_authorization_attempts = 25` across `22` unique scenarios.
5. **Execution semantics documented:** `authorize_and_execute()` models authorization decisions and simulated execution outcomes; it does not invoke real external protected tools.
