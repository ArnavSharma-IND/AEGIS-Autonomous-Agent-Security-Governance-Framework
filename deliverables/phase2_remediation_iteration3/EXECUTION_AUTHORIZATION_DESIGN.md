# Execution Authorization Design (Iteration 3)

1. Pure allowlist model: `bounded_execution` requires explicit non-empty `custom_bounds["allowed_commands"]` matching `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`.
2. Trusted scope propagation: `CanonicalActionGateway._authorize()` passes verified `task_goal` into `EnforcementController.enforce()`, which attaches `allowed_commands` / `allowed_targets` from `task_goal.allowed_targets` into `PolicyConstraint.custom_bounds`.
3. Path-qualified executables (`/`, `\`, drive letters) and known interpreters (`python`, `python3`, `node`, `nodejs`, `perl`, `ruby`, `bash`, `sh`, `zsh`, `powershell`, `pwsh`, `cmd`) are unconditionally rejected.
4. Shell chaining/redirection/substitution metacharacters (`;`, `&&`, `||`, `|`, `` ` ``, `$(`, `>`, `<`, `\r`, `\n`, `\x00`) are rejected.
5. **Limitation:** This is application-layer validation, not OS/container sandboxing.
