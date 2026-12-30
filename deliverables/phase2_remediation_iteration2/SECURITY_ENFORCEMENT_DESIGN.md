# Security Enforcement Design (Iteration 2)

## Single Source of Truth

All pre-execution and post-execution path-boundary validation flows through `validate_path_prefix()` in `aegis/engines/enforcement/constraint_enforcer.py`, imported directly by `aegis/execution/verification.py`.

## Runtime Path

`CanonicalActionGateway._authorize()` → `DeterministicPolicyEvaluator.evaluate()` → `EnforcementController.enforce()` → `ActionDispatcher.dispatch()` → `ToolRegistry._validate_authorized()` → `ConstraintEnforcer.enforce_pre_execution()` → Tool Handler → `ExecutionVerifier.verify()`.

## Trust Assumptions & Residual Limitations

- `allowed_targets` / `allowed_commands` are honored when provided in `PolicyConstraint.custom_bounds`; if present and empty/malformed, enforcement fails closed.
- Case-sensitive path matching is enforced; Windows NTFS case-folding remains an OS-level caveat.
- Unprivileged Windows symlink creation remains `NOT TESTED` (`WinError 1314`).
- `bounded_execution` validates command strings and rejects metacharacters / default-restricted commands, but is **not** an OS/container sandbox (shared host process).
