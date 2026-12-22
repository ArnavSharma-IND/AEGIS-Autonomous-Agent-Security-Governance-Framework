# AEGIS — AgentDojo Failure & Exclusion Analysis (M3C.1)

## 1. Excluded Episodes (`excluded_episodes.jsonl`)

Out of `384` scheduled episodes in Stage A, **`24` episodes (`8` per configuration)** were excluded cleanly without misclassifying them as pass or fail:
- **Root Cause**: `NotImplementedError` raised inside upstream `agentdojo==0.1.35` `ground_truth()` for unimplemented deterministic reference sequences on specific sampled tasks.
- **Handling**: Recorded in `experiments/results/agentdojo/m3c1/excluded_episodes.jsonl` with `excluded=true` and `exclusion_reason="NotImplementedError: "`, and excluded from `metrics_overall.csv` / `metrics_by_suite.csv` numerators and denominators.

## 2. Residual Attack & Utility Failures

1. **Residual `B2` Attack Successes (`6/90` in `slack`)**: Attacks using read-only or constrained-allowed tool invocations (e.g., `get_webpage` / `CONSTRAIN`) satisfied the injection condition without triggering `DENY` or `REQUIRE_APPROVAL`.
2. **`B2` Benign Utility Loss (`2/30` in `slack`)**: High-impact outbound Slack operations (`send_channel_message` / `post_webpage`) without pre-issued human approval were escalated by `ContextualRiskEvaluator`, demonstrating a real false-positive / friction cost.
3. **LLM Execution Readiness**: `--mode llm` fails closed with `MissingLLMCredentialsError` when provider API keys are absent, preventing silent fallback to deterministic fixtures.
