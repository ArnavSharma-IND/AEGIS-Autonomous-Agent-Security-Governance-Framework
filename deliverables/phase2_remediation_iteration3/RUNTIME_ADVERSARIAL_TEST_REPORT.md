# Runtime Adversarial Test Report (Iteration 3)

File: `tests/integration/test_phase2_iteration3_hardening.py`

Verified runtime-level tests through `CanonicalActionGateway` → `EnforcementController` → `ActionDispatcher` → `ToolRegistry` → `ConstraintEnforcer` → Handler → `ExecutionVerifier`:
- `TestRuntimeSendAuthorization`: authorized single send reaches handler; recipient differing from `approved_resource` blocked before handler (`called == []`); missing `allowed_targets` fails closed.
- `TestRuntimeBoundedExecution`: authorized `echo ok` reaches handler; `python`, `node`, `/bin/echo`, `./echo`, `C:\Windows\System32\cmd.exe`, `;`, `$(...)`, `>` blocked; missing `allowed_commands` fails closed; conflicting `command` vs `argv` blocked.
- `TestCustomBoundsFailClosed`: missing, `None`, empty, unknown `constraint_mode`, and extra unknown keys all raise `ExecutionBoundaryError`.
- `TestHardenedPathValidationAndSymlinks`: all 14 disallowed path classes rejected; safe nested path allowed; symlink escape test skips on unprivileged Windows (`WinError 1314`).

Result (`drawerrr_venv`, combined with Iter 2, Phase 2, Drawerrr adapter, gateway, unit, provenance, security): **127 passed, 1 skipped in 1.54s**.
