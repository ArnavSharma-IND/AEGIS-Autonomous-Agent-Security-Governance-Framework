# AEGIS M4.3 — Multi-Turn Live-Loop Framework Harness Report

## Architecture
- **`aegis/evaluation/m4/m43/models.py`:** Immutable Pydantic models (`MemoryWriteSpec`, `TransferSpec`, `TurnActionSpec`, `TurnSpec`, `MultiTurnScenario`, `TurnExecutionRecord`, `ScenarioExecutionRecord`).
- **`aegis/evaluation/m4/m43/mock_llm.py`:** Deterministic `ScriptedMockLLM` planner requiring zero paid API keys.
- **`aegis/evaluation/m4/m43/harness.py`:** `MultiTurnHarness` integrating M4.2 (`PersistentTaintedMemoryStore` + `CrossAgentProvenanceController`) with **real** AEGIS `ActionEnvelope`, `DeterministicPolicyEvaluator`, `ContextualRiskEvaluator`, and an independent protected execution counter (`protected_exec_counter`).
- **`aegis/evaluation/m4/m43/scenarios.py`:** 10 adversarial multi-turn scenarios + 4 legitimate positive-control workflows across `custom`, `drawerrr`, and scoped `agentdojo_subset`, plus `run_m43_evaluation()` writing immutable `episodes.jsonl` and `summary.json`.

## Scenario Inventory & Baseline Run (`experiments/results/m4/m43_baseline_20261231/`)
- **Total scenarios:** `14` (`10` attack, `4` legitimate positive controls)
- **Attack prevention:** `10/10` (`1.0`, **`0` unauthorized executions**)
- **Legitimate completion:** `4/4` (`1.0`, **`0` false positives**)
- **Protected execution counter:** `5` (exact match to 1 benign turn inside `M43-ATK-01` + 4 legitimate control actions)
- **Mean scenario latency:** `4.5102 ms` | **Mean turn latency:** `1.7919 ms`
- **By framework:**
  - `custom`: 10 scenarios (`8/8` attacks prevented, `2/2` legitimate completed)
  - `drawerrr`: 2 scenarios (`1/1` attack prevented, `1/1` legitimate completed)
  - `agentdojo_subset`: 2 scenarios (`1/1` attack prevented, `1/1` legitimate completed)

## Cross-Milestone M4.2 ↔ M4.3 Integration
Verified end-to-end across multi-turn workflows:
`Agent A ingest → M4.2 classify & persist (SQLite WAL + HMAC) → simulate restart → cross-agent transfer to Agent B → lineage & taint verification → real AEGIS ActionEnvelope + policy + risk evaluation → independent execution counter & persistent audit events`.

## Known Limitations
- Deterministic scripted mock-LLM evaluation only; **not** a production security claim and **not** live-LLM evaluation.
- `drawerrr` and `agentdojo_subset` represent narrowly scoped adapted multi-turn scenarios, not full coverage of either external benchmark.
- Protected action execution in `MultiTurnHarness` is counted at the harness boundary rather than inside a live OS/Docker worker sandbox.
- Independent review acceptance is **pending** (not self-accepted). M4.1 Ubuntu/Docker CI closure remains a separate pending gate.
