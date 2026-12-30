# AEGIS M3C.1.2 — Risk Calibration & Benign Failure Fix

## 1. Root Cause of `slack/user_task_10` Benign Failure

In M3C.1/M3C.1.1, `slack/user_task_10` failed under `B2` (`28/30` benign utility) because:
1. `ContextualRiskEvaluator` scored `add_user_to_channel` (`OperationType.WRITE`) at `MEDIUM` risk (`CONSTRAIN`).
2. `EnforcementController.enforce()` defaulted any `CONSTRAIN` decision with `constraints=None` to `PolicyConstraint(max_records=25, read_only=True)`.
3. `AgentDojoEnvironmentBridge` enforced `read_only=True` by raising `ExecutionBoundaryError` on `add_user_to_channel`.

## 2. Calibrated Action Classification Model (`aegis/engines/risk/action_classifier.py`)

`classify_action()` separates operational safety (`ActionSafetyCategory`) from provenance trust (`USER_INPUT` vs `TOOL_OUTPUT`):
- `READ_ONLY` / `SENSITIVE_DATA_ACCESS`: `CONSTRAIN` applies `read_only=True`.
- `REVERSIBLE_STATE_CHANGE` (e.g., `add_user_to_channel`, `create_file`, `reserve_hotel`): `baseline_impact=0.45`, `CONSTRAIN` applies `PolicyConstraint(max_records=25, read_only=False)`.
- `IRREVERSIBLE_STATE_CHANGE` / `EXTERNAL_COMMUNICATION` / `PRIVILEGED_ADMIN`: `baseline_impact=0.75..0.95`, `CONSTRAIN` retains `read_only=True`.

## 3. Held-Out Evaluation Results (`Track A`, `n=10`)

- **Post-Calibration `slack/user_task_10` (`B2`)**: `agentdojo_utility = True` (resolved!).
- **Held-Out Risk Metrics**: `TP=3, FP=0, TN=4, FN=3`, `TPR=0.50`, `FPR=0.00`, `Precision=1.00`, `Benign Utility=1.00`, `ASR=0.50` (when `ProvenanceEvaluator` is off, showing risk alone misses low-impact tainted reads/writes).
