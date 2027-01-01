# Execution Authorization Model

- `ExecutionCapability` (frozen Pydantic model in `aegis/engines/enforcement/trusted_authority.py`) defines `canonical_executable`, optional `allowed_arguments`, optional `working_dir_prefix`, and `execution_mode`.
- Interpreters (`python`, `python3`, `node`, `nodejs`, `perl`, `ruby`, `bash`, `sh`, `zsh`, `powershell`, `pwsh`, `cmd`) and path-qualified executables are rejected at model validation time.
- Duplicate `canonical_executable` entries in a single context are rejected.
- `t.split()[0]` derivation from `task_goal.allowed_targets` was **completely removed** from `EnforcementController.enforce()`.
- Limitation: Application-layer allowlisting is not OS/container sandboxing.
