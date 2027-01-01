# Execution Capability Enforcement Report (Iteration 5)

| Field | Enforced? | Location | Failure Behavior |
|---|---|---|---|
| `canonical_executable` | Yes | `ExecutionCapability` + `_validate_bounded_execution` | Rejects interpreters, path-qualified binaries, non-allowlisted names |
| `allowed_arguments` | Yes | `_validate_bounded_execution` | Rejects any arg token outside `allowed_arguments` (`()` allows 0 args) |
| `working_dir_prefix` | Yes | `_validate_bounded_execution` via `validate_path_prefix` | Fails closed if `cwd`/`working_dir`/`workdir` missing, escaping, or sibling prefix |
| `execution_mode` | Yes | `ExecutionCapability` + `_validate_bounded_execution` | Rejects any mode other than `"bounded_execution"` |

Not claimed: OS-level / kernel / container sandboxing.
