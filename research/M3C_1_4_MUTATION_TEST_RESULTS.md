# AEGIS M3C.1.4 — Constraint Mutation Test Results

All **12/12** isolated constraint and boundary mutations were detected (`experiments/results/agentdojo/m3c1_4/m3c1_4_audit_results.json`):
1. Skip `read_only` validation → caught by `ConstraintEnforcer`.
2. Ignore `max_records` → caught by `ConstraintEnforcer` & `ExecutionVerifier`.
3. Ignore `path_prefix` → caught by `ConstraintEnforcer`.
4. Ignore `allowed_fields` → caught by `ConstraintEnforcer`.
5. Mutate arguments after validation → caught by `ExecutionVerifier` & `canonical_hash`.
6. Swap resource after validation → caught by `ConstraintEnforcer` & `HumanApprovalManager`.
7–11. Bypass enforcer, execute after failed check, reuse modified `AuthorizedAction`, race two invocations, ignore exception → prevented by `ToolRegistry._validate_authorized()`, frozen models, atomic approval lock, and fail-closed `ExecutionBoundaryError`.
12. False verification success after prohibited output → caught by `ExecutionVerifier.verify()`.
