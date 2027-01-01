# M3.2 POSIX Cleanup Verification Report

- **File:** `aegis/execution/worker/process_control.py`
- **Change:** Added bounded post-`SIGKILL` verification loop (`verify_seconds: float = 0.5`) polling `os.killpg(pgid, 0)`.
- **Outcomes:**
  - Group disappears after `SIGTERM` -> returns `True` without sending `SIGKILL`.
  - Group survives `SIGTERM`, receives `SIGKILL`, disappears within `verify_seconds` -> returns `True`.
  - Group still present when `verify_seconds` expires -> returns `False` (never falsely claims success).
  - `PermissionError` during any phase -> returns `False`.
- **Evidence (unit-tested with mocked `os.killpg`/`os.getpgrp` on Windows host):**
  - `test_posix_cleanup_child_exits_after_sigterm_without_sigkill` — PASSED
  - `test_posix_cleanup_verifies_disappearance_after_sigkill` — PASSED
  - `test_posix_cleanup_returns_false_on_verify_timeout_and_permission_error` — PASSED
  - `test_terminate_process_group_polls_killpg_and_escalates_to_sigkill` — PASSED
- **Note:** Real Linux OS verification still requires Linux CI.
