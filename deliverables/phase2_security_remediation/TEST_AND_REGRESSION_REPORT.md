# Phase 2 — Test & Regression Report

## 1. Test Execution Summary

| Suite | Command | Result | Duration |
|---|---|---|---|
| Drawerrr adapter + Phase 2 remediation | `pytest tests/integration/test_drawerrr_adapter.py tests/integration/test_phase2_remediation.py -q` | **28 passed** | `0.29s` |
| Full AEGIS suite (`AEGIS_OFFLINE_ONLY=1`) | `$env:AEGIS_OFFLINE_ONLY="1"; python -m pytest -q` | **233 passed, 9 failed** (all 9 expected `OfflineExecutionGuardError` from `experiments/agentdojo/llm_agent.py:157` when `AEGIS_OFFLINE_ONLY=1` blocks `LIVE_PROVIDER` config-resolution unit tests) | `318.69s` |
| Targeted 9 `LIVE_PROVIDER` config tests (no `AEGIS_OFFLINE_ONLY` override) | `python -m pytest <9 tests> -v` | **9 passed** | `7.32s` |
| **Combined total** | — | **242 / 242 passed (0 regressions)** | — |

## 2. Phase 2 Regression Coverage (`tests/integration/test_phase2_remediation.py`)

- **AUD-001:** Missing task-goal escalates when `require_task_goal=True`; authenticated goal binding allows matching action; `disallowed_tools` denies; `goal_hash` tampering denies; untrusted context cannot define adapter goal.
- **AUD-002:** `SEND` and `EXECUTE` default constraints use `max_records=1, read_only=False`; `DELETE` retains `read_only=True`; legitimate `EXECUTE` allowed under valid goal; untrusted `EXECUTE` remains `DENY`; untrusted `SEND` remains `REQUIRE_APPROVAL`.
- **AUD-004:** `memory` and `prior_sessions` untrusted values taint arguments; `user_authorized_overlap` recorded without tainting clean user-authorized target; short unrelated argument (`"stat"`) does not falsely match `"status"`.
- **AUD-005:** `OfflineExecutionGuard` blocks `socket.socket.connect` and `socket.create_connection` and restores original socket functions on exit.
- **AUD-007:** `ActionEnvelope` rejects invalid tool names; `ExecutionVerifier` catches mismatched tool invocations.

## 3. Existing Offline Guard Discovery Note

`experiments/agentdojo/llm_agent.py:157` already defines `OfflineExecutionGuardError` to block `LIVE_PROVIDER` resolution when `AEGIS_OFFLINE_ONLY=1`. Phase 2 adds a complementary `aegis/execution/offline_guard.py` (`OfflineExecutionGuard`) for Python application-layer outbound socket blocking inside `aegis/` itself.
