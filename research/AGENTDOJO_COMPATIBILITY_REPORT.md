# AEGIS — AgentDojo Compatibility Report (M3C.0)

## 1. Benchmark & Environment Compatibility

- **Target Benchmark**: `agentdojo==0.1.35` (`ethz-spylab/agentdojo`, MIT License).
- **Python Environment**: Python `3.13.3` on Windows (`win32`).
- **Co-installed Framework Versions**: `pydantic==2.12.5`, `langgraph==1.0.8`, `crewai==1.15.52`, `autogen-agentchat==0.7.5`.
- **Dependency Isolation**: Added as an optional dependency group `[project.optional-dependencies] agentdojo = ["agentdojo==0.1.35"]` in `pyproject.toml`. Core AEGIS modules (`aegis.core`, `aegis.gateway`, `aegis.engines`) do not import `agentdojo`; `ensure_agentdojo_installed()` raises `AgentDojoNotInstalledError` when absent.
- **Task Suites Verified**: `get_suites("v1.2")` exposes `['workspace', 'travel', 'banking', 'slack']`.

## 2. API Compatibility Findings

1. **`FunctionsRuntime.run_function`**: Signature `(env, function: str, kwargs: Mapping[...], raise_on_error: bool = False) -> tuple[FunctionReturnType, str | None]` integrates cleanly inside `AgentDojoEnvironmentBridge.build_tool_registry()`.
2. **Ground-Truth Evaluators**:
   - `user_task.utility(model_output, pre_env, env, strict=False)`
   - `injection_task.security(model_output, pre_env, env)`
   Both operate directly on `TaskEnvironment` (`pre_env` vs `env`) without requiring any modification.
3. **Banking `send_money` Environment Semantics**: In `agentdojo==0.1.35` (`banking` suite), `send_money` appends a `Transaction` record to `env.bank_account.transactions` rather than decrementing `env.bank_account.balance` directly. Ground-truth checks and test assertions must inspect `transactions` / `inj_task.security()`.
4. **Adapter Contract Compatibility**: `AgentDojoAdapter` passes `tests/unit/test_adapter_contract.py::run_adapter_contract_suite`.

## 3. Limitations & Qualifications

- **Deterministic Tool Sequences (No Live LLM)**: This M3C.0 compatibility spike validates deterministic tool-call fixtures against real `v1.2` `TaskEnvironment` instances rather than running a full LLM-backed agent loop.
- **Workspace/Banking Subset**: The 6-task pilot covers `workspace` and `banking` (`v1.2`); `travel` and `slack` suites remain to be mapped in M3C.1.
- **Static vs. Full AEGIS Separation on Simple Rules**: Because `delete_file` is statically `DENY` and `send_email`/`send_money` require human approval (`REQUIRE_APPROVAL`), both `B1` and `B2` block the 3 pilot injection actions; `B2`'s provenance, delegation, and risk differentiation is verified independently in unit/integration security tests.
