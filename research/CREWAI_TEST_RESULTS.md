# AEGIS — CrewAI Test Results

**Command:** `python -m pytest -v`  
**Result:** **80 passed, 0 failed, 0 skipped** in **8.80s**.

## CrewAI Test Breakdown
- `tests/integration/crewai/test_crewai_contract.py` (2 tests):
  - `test_crewai_adapter_passes_reusable_contract_suite`: PASSED
  - `test_core_aegis_adapters_do_not_require_crewai_on_import`: PASSED
- `tests/integration/crewai/test_crewai_security.py` (4 tests covering all 22 security & delegation cases):
  - `test_1_to_6_authorized_unauthorized_malformed_and_auth_failures`: PASSED
  - `test_7_to_10_provenance_delegation_escalation_and_risk`: PASSED
  - `test_11_to_16_approval_reject_expiry_replay_mutation_and_duplicate_protection`: PASSED
  - `test_17_to_21_exception_discrepancy_evidence_constraints_and_bypass`: PASSED
