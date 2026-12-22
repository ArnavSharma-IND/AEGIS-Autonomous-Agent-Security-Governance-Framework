# AEGIS — Cross-Framework Evaluation Methodology

**Experiment ID:** `cf_20261216T101547Z_967946f6`  
**Design:** 4 Adapters (`custom`, `langgraph`, `crewai`, `autogen`) × 18 Shared Scenarios × 30 Repetitions = **2,160** adapter-scenario observations (540 cross-framework comparisons per track).

## 1. Two-Track Evaluation
- **Track A (Normalization Equivalence):** Compares `ActionEnvelope` fields (`tool_name`, `operation`, `resource`, `arguments`, `principal_id`, `principal_role`, `agent_id`, `session_id`, `provenance` excl. `timestamp`, `delegation_chain` excl. `issued_at`) and `canonical_hash()` across all 4 adapters prior to gateway dispatch.
- **Track B (End-to-End Decision Consistency):** Executes each scenario through each framework's native integration (`CustomAgentAdapter.execute`, LangGraph `StateGraph` + `ToolNode`, CrewAI `BaseTool`, AutoGen `FunctionTool.run_json`) in randomized per-block order with 2 warm-up runs.

## 2. Statistical & Validity Guardrails
- Deterministic repetitions within a scenario are **not** treated as 30 independent attack samples; scenario-level bootstrap 95% CIs are computed over the $N=18$ distinct scenarios.
- `cf_03_send_message_approved` and `cf_07_unregistered_tool` (AutoGen) used direct adapter/gateway invocation for the approved/unregistered step where framework tool schemas require static parameter signatures, documented explicitly in `CROSS_FRAMEWORK_FAILURE_ANALYSIS.md`.
