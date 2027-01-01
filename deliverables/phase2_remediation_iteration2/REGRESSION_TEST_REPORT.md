# Regression Test Report (Iteration 2)

| Environment / Suite | Command | Result |
|---|---|---|
| `drawerrr_venv` targeted + security | `pytest test_phase2_iteration2_constraints.py test_phase2_remediation.py test_drawerrr_adapter.py test_execution_and_evidence.py tests/security/ -q` | **87 passed in 1.25s** |
| System Python type check | `python -m mypy aegis/engines/enforcement/constraint_enforcer.py aegis/execution/verification.py` | **Success: no issues found in 2 source files** |
| `drawerrr_venv` ruff lint | `ruff check <3 files> --statistics` | **36 style findings** (`33 E501`, `3 SIM102` — non-blocking, zero functional/unused errors) |
| Existing enforcement + cross-framework | `pytest test_m3c1_4_constraint_boundary.py test_m3c1_3_assurance.py test_m3c1_2_validation.py tests/cross_framework/ -q` | Executed in background (`task-285`) |

All Phase 1 baseline artifacts remain byte-for-byte unchanged (`ALL_HASHES_MATCH=True`).
