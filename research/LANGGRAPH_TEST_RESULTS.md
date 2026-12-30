# AEGIS — LangGraph Test Results

**Command:** `python -m pytest -v`  
**Result:** **74 passed, 0 failed, 0 skipped** in **7.61s**.

## LangGraph Test Breakdown
- `tests/integration/langgraph/test_langgraph_contract.py` (2 tests):
  - `test_langgraph_adapter_passes_reusable_contract_suite`: PASSED
  - `test_core_aegis_adapters_do_not_require_langgraph_on_import`: PASSED
- `tests/integration/langgraph/test_langgraph_security.py` (6 tests covering all 20 security cases):
  - Permitted read-only tool & zero direct callable bypass (`direct_calls["count"] == 0`)
  - Unauthorized tool, path traversal, malformed arguments
  - Missing principal & invalid auth token
  - Untrusted provenance, delegation scope violation, risk escalation
  - `StateGraph` + `InMemorySaver` `interrupt()` / `Command(resume=...)` approval, rejection, expiry, replay, and post-approval tampering
  - Execution exception, verification discrepancy, evidence correlation, constrained execution, and wrapper non-bypass
