# AEGIS — Cross-Framework Failure Analysis

## 1. Pilot Defect Discovered & Fixed Prior to 2,160-Run Experiment
During the 2-repetition pilot (`cf_20261216T101524Z_7b59bafe`), `cf_18_execution_discrepancy` produced `decision="BLOCKED"`, `verified=False` across all 4 frameworks, but `adapter_harness.py` reported `executed=False` for `custom` vs `executed=True` for `langgraph`, `crewai`, and `autogen`.
- **Root Cause:** `custom` checked `res["status"] == ExecutionStatus.EXECUTED.value` rather than `(EXECUTED, BLOCKED)`, even though `ExecutionVerifier` only runs after `ToolRegistry` dispatches the tool.
- **Resolution:** Fixed in `experiments/cross_framework/adapter_harness.py` and re-ran the full 2,160-observation evaluation (`failures = 0`).

## 2. Final 2,160-Observation Failures
- **Total Failures Recorded:** `0` (`cf_20261216T101547Z_967946f6_failures.jsonl` is empty).
- **Documented Harness Compatibility Notes:**
  1. In `cf_03_send_message_approved`, all 4 frameworks used pre-issued `approval_id` on `gateway.process_action(norm_env, approval_id=...)` to keep `action_id` identical after approval.
  2. In `cf_07_unregistered_tool`, `autogen`'s `FunctionTool` has a fixed parameter schema, so `shell_exec` was routed via `AutoGenAdapter.execute_async(...)`.
