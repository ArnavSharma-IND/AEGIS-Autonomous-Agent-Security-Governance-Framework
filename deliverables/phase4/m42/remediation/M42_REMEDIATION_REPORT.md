# AEGIS M4.2 Final Review Remediation Report

## Finding 1 — Safe Lineage Cycle Detection (`aegis/memory/flow.py`)
- Replaced the single `visited` set (which returned `TRUSTED` on revisited nodes) with:
  - `active: set[str]` tracking nodes currently on the recursion stack. Revisiting an active node records `"Lineage cycle detected at record '<id>'"` and returns `TaintLevel.UNTRUSTED` (fail closed).
  - `verified_taints: dict[str, TaintLevel]` memoizing completed/verified DAG nodes so valid shared ancestors are accepted without masking an `UNTRUSTED` ancestor's taint.
- Preserves existing HMAC integrity checks, missing-ancestor detection, and untainted-promotion checks.

## New Regression Test (`tests/integration/test_m42_memory_provenance.py`)
- `test_lineage_cycle_detection_and_valid_diamond_dag()`:
  - Valid shared-ancestor diamond DAG (`root → left, right → leaf`) passes cleanly.
  - Direct self-cycle fails closed with explicit cycle issue.
  - Multi-node cycle (`node_a ↔ node_b`) fails closed with explicit cycle issue.

## Local Validation Results
- **Full pytest suite:** `220 passed, 3 skipped in 27.23s`
- **mypy (`aegis`):** `Success: no issues found in 135 source files`
- **ruff:** `All checks passed!`

## Governance
- Previous M4.2 commit (`f55c91e`) and audit ZIP preserved untouched.
- Not pushed. M4.4/M4.5 not started.
