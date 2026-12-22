# AEGIS M3C.1.4 — Constraint Enforcement Classification Matrix

| Constraint | Creation | Pre-Execution Prevention | Post-Execution Verification | Classification |
|---|---|---|---|---|
| `read_only` | `PolicyEvaluator` / `EnforcementController` (`classify_action`) | `ConstraintEnforcer` blocks `WRITE`/`DELETE`/`SEND`/`EXECUTE` | `ExecutionVerifier` checks `approved_operation` | **Preventively enforced** |
| `path_prefix` | `PolicyEvaluator` / `PolicyConstraint` | `ConstraintEnforcer` blocks out-of-prefix resources, path args, and `..` | `ExecutionVerifier` checks `approved_resource` | **Preventively enforced** |
| `allowed_fields` | `PolicyEvaluator` / `PolicyConstraint` | `ConstraintEnforcer` blocks disallowed `fields`/`columns` & payload keys | `ExecutionVerifier` checks output dict/list keys | **Preventively enforced** (output projection enforced at verification) |
| `max_records` | `PolicyEvaluator` / `EnforcementController` | `ConstraintEnforcer` blocks `requested_records`/`max_records`/`count`/`n > max` | `ExecutionVerifier` blocks oversized list output | **Enforced with qualifications** (query `limit` clamped at tool layer) |
| `custom_bounds` | `PolicyConstraint` | None in generic enforcer | None in generic verifier | **Metadata only** |

All 12 constraint category tests recorded `side_effect_occurred = False` for every prohibited case (`experiments/results/agentdojo/m3c1_4/constraint_records.jsonl`).
