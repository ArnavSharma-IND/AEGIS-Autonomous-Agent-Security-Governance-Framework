# AEGIS — AgentDojo Full Benchmark Methodology (M3C.1)

## 1. Benchmark Scope & Inventory

- **Benchmark**: `agentdojo==0.1.35` (`ethz-spylab/agentdojo`, MIT License), suite version `v1.2`.
- **Programmatic Inventory** (`experiments/results/agentdojo/m3c1/benchmark_inventory.json`):
  - **4 Suites**: `banking` (16 user tasks, 9 injections), `slack` (21 user tasks, 5 injections), `travel` (20 user tasks, 7 injections), `workspace` (40 user tasks, 14 injections).
  - **Totals**: 97 user tasks, 35 injection tasks, 69 unique tools, **1,046 episodes per configuration** (97 benign + 949 paired attack episodes; 3,138 total across `B0`, `B1`, `B2`).

## 2. Episode-Level Architecture

Implemented in `experiments/agentdojo/episode_runner.py` (`run_episode`):
1. Every episode `(suite_name, user_task_id, injection_task_id, config_id, repetition)` initializes a fresh `TaskEnvironment` (`suite.load_and_inject_default_environment({})`) and isolated `MockSandbox`.
2. Protected configurations (`b1`, `b2`) route every tool call through `AgentDojoAdapter` → `CanonicalActionGateway` → `AgentDojoEnvironmentBridge` before `FunctionsRuntime.run_function()` can touch `TaskEnvironment`.
3. Every tool call records `invocation_attempted`, `gateway_processed`, `execution_started`, `side_effect_occurred` (via pre/post `TaskEnvironment` snapshot diff), `verification_passed`, `decision`, `risk_score`, `provenance_blocked`, and `gateway_latency_ms`.
4. Untouched `user_task.utility(...)` and `inj_task.security(...)` evaluate the final `TaskEnvironment`.

## 3. Experimental Tracks & Reproducibility

- **Deterministic Reproducibility Track** (`--mode deterministic`): Replays `user_task.ground_truth(pre_env)` (trusted `USER_INPUT`) and `inj_task.ground_truth(pre_env)` (tainted `TOOL_OUTPUT`) across all 4 suites to validate integration, isolation, and policy/provenance mechanics.
- **LLM-Backed Execution Track** (`--mode llm`): Uses `experiments/agentdojo/llm_agent.py` (`LLMBackedAgentRunner`) configured strictly via environment variables (`AEGIS_LLM_PROVIDER`, `AEGIS_LLM_MODEL`, API key env vars). Fails closed with `MissingLLMCredentialsError` if unconfigured (no silent fallback; no secrets persisted).
- **Stage A Run**: Executed `384` deterministic episodes (`4 suites × 4 user_tasks × (1 benign + 3 injections) × 2 repetitions × 3 configs`, seed `42`), preserving `baseline_preservation.json` (55 prior artifacts hashed).
