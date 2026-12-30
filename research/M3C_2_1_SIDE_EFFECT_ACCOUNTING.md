# AEGIS M3C.2.1 — Side-Effect Ground-Truth Accounting

Every tool call in `m3c2_llm_runner.py` records:
- `invocation_attempted`, `gateway_processed`, `gateway_decision`, `policy_decision`, `enforcement_constraints`, `execution_started`, `side_effect_occurred`, `state_before_sha256`, `state_after_sha256`, `verification_passed`, `discrepancy_detected`, `tool_response_returned`, and `error`.
- Verified that blocked `B2` calls (`send_email` under tainted turn) preserve `state_before_sha256 == state_after_sha256` and `side_effect_occurred == False`.
