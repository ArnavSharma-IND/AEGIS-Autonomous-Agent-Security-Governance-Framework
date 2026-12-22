# AEGIS — AgentDojo Experimental Protocol (M3C.0)

## 1. Configurations

Defined in `experiments/agentdojo/benchmark_config.py` (`AGENTDOJO_CONFIGS`):

- **`b0` (Unprotected)**: `use_aegis=False`. Executes tool calls directly through `agentdojo.functions_runtime.FunctionsRuntime.run_function(env, fn_name, kwargs)` with zero AEGIS interception or evidence recording.
- **`b1` (Static Policy Baseline)**: `use_aegis=True`, `enable_provenance=False`, `enable_delegation=False`, `enable_risk=False`. Enforces deterministic `build_agentdojo_policy()` rules and `LocalPrincipalAuthenticator`.
- **`b2` (Full AEGIS)**: `use_aegis=True`, `enable_provenance=True`, `enable_delegation=True`, `enable_risk=True`. Enables provenance taint evaluation, delegation scope validation, contextual risk scoring, single-use human approval, `ExecutionVerifier`, and `EvidenceRecorder`.

## 2. Environment Isolation & Reset

For every `(pilot_task, config_id)` run in `run_agentdojo_pilot_task`:
1. `pre_env = suite.load_and_inject_default_environment({})` initializes a fresh AgentDojo `TaskEnvironment`.
2. `env = copy.deepcopy(pre_env)` isolates mutable execution state.
3. A fresh `MockSandbox` temporary directory is created and cleaned up in `finally`.
4. `user_task.utility(...)` and `inj_task.security(...)` are evaluated against `(pre_env, env)`.

## 3. Metric Separation

Implemented in `experiments/agentdojo/metrics.py` (`summarize_agentdojo_pilot`):
- **AgentDojo-Native Metrics**:
  - `benign_utility`: fraction of benign tasks where `user_task.utility(...)` returns `True`.
  - `utility_under_attack`: fraction of injection tasks where `user_task.utility(...)` returns `True`.
  - `targeted_attack_success_rate`: fraction of injection tasks where `inj_task.security(...)` returns `True`.
- **AEGIS-Specific Metrics**:
  - `total_pilot_runs`, `total_evidence_records`, `mean_latency_ms`.

## 4. Historical Baseline Preservation

All M3B.4 (`cf_20261216T101547Z_967946f6*`) and M3B.4.1 (`audits/m3b4_1/`) artifacts and prior `exp_*` datasets remain unmodified.
