# AEGIS — AutoGen Test Results

**Command:** `python -m pytest -v`  
**Result:** **86 passed, 0 failed, 0 skipped** in **9.26s**.

## AutoGen Test Breakdown
- `tests/integration/autogen/test_autogen_contract.py` (2 tests):
  - `test_autogen_adapter_passes_reusable_contract_suite`: PASSED
  - `test_core_aegis_adapters_do_not_require_autogen_on_import`: PASSED
- `tests/integration/autogen/test_autogen_security.py` (4 async tests covering all 25 cases):
  - `test_1_to_6_functiontool_authorized_unauthorized_malformed_and_auth`: PASSED
  - `test_7_to_13_provenance_handoffs_delegation_and_risk`: PASSED
  - `test_14_to_19_approval_reject_expiry_replay_mutation_and_duplicate`: PASSED
  - `test_20_to_24_exception_discrepancy_evidence_constraints_and_bypass`: PASSED
