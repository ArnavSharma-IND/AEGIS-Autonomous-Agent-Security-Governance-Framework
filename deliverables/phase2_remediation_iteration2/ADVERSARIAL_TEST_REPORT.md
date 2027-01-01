# Adversarial Test Report (Iteration 2)

File: `tests/integration/test_phase2_iteration2_constraints.py`

Covered adversarial classes:
- Unknown / non-string `constraint_mode` (fail-closed)
- `scoped_single_send`: comma/list/nested multi-recipient, cross-key (`to` + `cc`), malformed recipient dict, missing recipient/resource, out-of-scope `allowed_targets`, empty `allowed_targets`
- `bounded_execution`: `rm`, `curl`, `bash`, `sudo`; metacharacters (`;`, `&&`, `|`, `$(...)`, backticks); outside `allowed_commands`; command/resource mismatch; missing command
- `max_records`: `count > max`, `0`, `-2`, `True` (bool trap), `2.5`, `"3"`, `top_k`, `batch_size`, nested `page_size`, invalid soft `limit` (`0`, `True`)
- `path_prefix`: `safe2/file.txt`, `safe-other/file.txt`, `safe/../outside.txt`, `safe\..\outside.txt`, `../safe/file.txt`, `SAFE/file.txt`, `C:/safe/file.txt`, `""`, null byte — asserted rejected on **both** `ConstraintEnforcer` and `ExecutionVerifier`.

Result: **87 passed in 1.25s** (combined targeted + Phase 2 + Drawerrr + security + `test_execution_and_evidence.py`).
